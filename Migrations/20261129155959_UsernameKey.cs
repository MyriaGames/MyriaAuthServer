using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Myria.Server.Auth.Migrations
{
    /// <inheritdoc />
    public partial class UsernameKey : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "UsernameKey",
                table: "Users",
                type: "TEXT",
                maxLength: 120,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Users_UsernameKey",
                table: "Users",
                column: "UsernameKey",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Users_UsernameKey",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "UsernameKey",
                table: "Users");
        }
    }
}
