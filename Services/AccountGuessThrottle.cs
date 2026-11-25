using System.Collections.Concurrent;

namespace Myria.Server.Auth.Services
{
    // Friction against guessing ONE account's password from many addresses (security review
    // 2026-11-25, A07 F2). The "auth" rate limit (Program.cs) is per IP, so a set of proxies multiplied
    // it; this counts failures per USERNAME instead, whichever IP they come from.
    //
    // After Threshold failures within Window, further attempts for that username are handled one at a
    // time with a Pause before each - at most ~12 guesses a minute for the whole internet. Deliberately
    // NOT a lockout: the right password still works (after the pause), so a stranger hammering a name
    // can slow its owner down by seconds but never lock them out. Only when more than MaxWaiting
    // attempts are already queued for the name are further ones refused (429) - that only happens
    // under a real distributed attack.
    //
    // Unknown usernames are counted exactly like real ones, so this reveals nothing about which
    // accounts exist. In memory only: a restart forgets the counters, which is fine for friction.
    public sealed class AccountGuessThrottle(TimeProvider clock, Func<TimeSpan, Task> delay)
    {
        public const int Threshold = 10;
        public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
        public static readonly TimeSpan Pause = TimeSpan.FromSeconds(5);
        public const int MaxWaiting = 10;

        private sealed class Entry
        {
            public readonly object Gate = new();
            public readonly Queue<DateTimeOffset> Failures = new();
            public readonly SemaphoreSlim Turn = new(1, 1);
            public int Waiting;
        }

        private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
        private int _calls;

        public AccountGuessThrottle() : this(TimeProvider.System, Task.Delay) { }

        /// <summary>
        /// Waits until this attempt may check a password for <paramref name="username"/>. Returns null if
        /// too many attempts are already queued for it (answer 429); otherwise a turn to dispose when the
        /// check is done. Report the outcome with <see cref="RecordFailure"/> / <see cref="RecordSuccess"/>.
        /// </summary>
        public async Task<IDisposable?> EnterAsync(string username)
        {
            PruneOccasionally();
            var entry = _entries.GetOrAdd(Key(username), _ => new Entry());

            bool slow;
            lock (entry.Gate)
            {
                DropOld(entry);
                slow = entry.Failures.Count >= Threshold;
            }
            if (!slow)
                return NoTurn.Instance;

            if (Interlocked.Increment(ref entry.Waiting) > MaxWaiting)
            {
                Interlocked.Decrement(ref entry.Waiting);
                return null;
            }

            await entry.Turn.WaitAsync();
            try
            {
                await delay(Pause);
            }
            finally
            {
                Interlocked.Decrement(ref entry.Waiting);
            }
            return new Turn(entry.Turn);
        }

        public void RecordFailure(string username)
        {
            var entry = _entries.GetOrAdd(Key(username), _ => new Entry());
            lock (entry.Gate)
            {
                DropOld(entry);
                entry.Failures.Enqueue(clock.GetUtcNow());
            }
        }

        public void RecordSuccess(string username)
        {
            if (_entries.TryGetValue(Key(username), out var entry))
                lock (entry.Gate) entry.Failures.Clear();
        }

        private static string Key(string? username) => (username ?? "").Trim();

        private void DropOld(Entry entry)
        {
            var cutoff = clock.GetUtcNow() - Window;
            while (entry.Failures.Count > 0 && entry.Failures.Peek() < cutoff)
                entry.Failures.Dequeue();
        }

        // Forget names nobody failed on within the window, so spraying many usernames can't grow this
        // without bound (the per-IP limit already slows that down to 5 a minute per address).
        private void PruneOccasionally()
        {
            if (Interlocked.Increment(ref _calls) % 500 != 0) return;
            foreach (var (key, entry) in _entries)
            {
                lock (entry.Gate)
                {
                    DropOld(entry);
                    if (entry.Failures.Count == 0 && Volatile.Read(ref entry.Waiting) == 0 && entry.Turn.CurrentCount == 1)
                        _entries.TryRemove(key, out _);
                }
            }
        }

        private sealed class Turn(SemaphoreSlim semaphore) : IDisposable
        {
            private int _released;
            public void Dispose()
            {
                if (Interlocked.Exchange(ref _released, 1) == 0)
                    semaphore.Release();
            }
        }

        private sealed class NoTurn : IDisposable
        {
            public static readonly NoTurn Instance = new();
            public void Dispose() { }
        }
    }
}
