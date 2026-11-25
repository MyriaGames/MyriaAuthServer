using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Myria.Server.Auth.Migrations
{
    /// <inheritdoc />
    public partial class AddResetContactEmail : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ContactEmail",
                table: "PasswordResetRequests",
                type: "TEXT",
                maxLength: 254,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ContactEmail",
                table: "PasswordResetRequests");
        }
    }
}
