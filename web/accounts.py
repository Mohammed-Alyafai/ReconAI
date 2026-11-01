"""Operator-only local password recovery; requires access to the server filesystem."""

import argparse
import getpass

from werkzeug.security import generate_password_hash

from reconai.core import database, governance


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["reset-password"])
    parser.add_argument("username")
    args = parser.parse_args(argv)
    password = getpass.getpass("New password (at least 12 characters): ")
    confirm = getpass.getpass("Repeat new password: ")
    if password != confirm:
        parser.error("Passwords do not match.")
    try:
        governance.validate_password(password)
    except ValueError as error:
        parser.error(str(error))
    database.init_db()
    with governance.connection() as conn:
        row = conn.execute("SELECT id,password_hash FROM users WHERE username=?", (args.username.lower(),)).fetchone()
        if not row or not row["password_hash"]:
            parser.error("Local password account not found.")
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(password, method="scrypt"), row["id"]))
        conn.execute("DELETE FROM user_sessions WHERE user_id=?", (row["id"],))
        governance.audit(conn, None, "operator.password_reset", row["id"])
    print("Password reset. All sessions for this account have ended; its role and activation state are retained.")


if __name__ == "__main__":
    main()
