#!/usr/bin/env python3
"""
FileGuardian account management from a terminal (headless servers, Docker, or
password recovery). Anyone who can run this already controls the server and its
database, so it is the trusted recovery path when no admin can sign in.

    python scripts/manage_users.py add alice --role analyst
    python scripts/manage_users.py list
    python scripts/manage_users.py passwd alice
    python scripts/manage_users.py role alice admin
    python scripts/manage_users.py delete alice

Passwords are prompted without echo; use --password-stdin for automation:
    echo "$PASSWORD" | python scripts/manage_users.py add ci-bot --role viewer --password-stdin
"""
import argparse
import getpass
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import auth          # noqa: E402
from database import db        # noqa: E402

ACTOR = f"cli:{getpass.getuser()}"


def _read_password(args, username: str) -> str:
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass(f"New password for {username}: ")
        if password != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
    problem = auth.password_problem(password, username)
    if problem:
        sys.exit(problem)
    return password


def cmd_add(args) -> None:
    problem = auth.username_problem(args.username) or auth.role_problem(args.role)
    if problem:
        sys.exit(problem)
    password = _read_password(args, args.username)
    try:
        db.create_user(args.username, auth.hash_password(password), args.role)
    except sqlite3.IntegrityError:
        sys.exit(f"An account named '{args.username}' already exists.")
    db.add_policy_audit_log("USER_CREATE", args.username, "", args.role, user=ACTOR, reason="Created from the command line")
    print(f"Created {args.role} account '{args.username}'.")


def cmd_list(args) -> None:
    users = db.list_users()
    if not users:
        print("No accounts yet.")
        return
    print(f"{'USERNAME':<24}{'ROLE':<10}LAST SIGN-IN")
    for u in users:
        last = time.strftime("%Y-%m-%d %H:%M", time.localtime(u["last_login_at"])) if u["last_login_at"] else "never"
        print(f"{u['username']:<24}{u['role']:<10}{last}")


def _require(username: str) -> dict:
    user = db.get_user(username)
    if not user:
        sys.exit(f"No account named '{username}'.")
    return user


def cmd_passwd(args) -> None:
    user = _require(args.username)
    password = _read_password(args, user["username"])
    db.update_user(user["username"], password_hash=auth.hash_password(password))
    db.add_policy_audit_log("USER_UPDATE", user["username"], "", "password reset", user=ACTOR,
                            reason="Password reset from the command line; existing sessions ended")
    print(f"Password for '{user['username']}' changed; their existing sessions have been signed out.")


def cmd_role(args) -> None:
    user = _require(args.username)
    problem = auth.role_problem(args.role)
    if problem:
        sys.exit(problem)
    if user["role"] == "admin" and args.role != "admin" and db.count_admins() <= 1:
        sys.exit("That is the last admin account; promote someone else first.")
    db.update_user(user["username"], role=args.role)
    db.add_policy_audit_log("USER_UPDATE", user["username"], user["role"], f"role={args.role}", user=ACTOR,
                            reason="Role changed from the command line")
    print(f"'{user['username']}' is now {args.role}.")


def cmd_delete(args) -> None:
    user = _require(args.username)
    if user["role"] == "admin" and db.count_admins() <= 1:
        sys.exit("That is the last admin account; create another admin first.")
    db.delete_user(user["username"])
    db.add_policy_audit_log("USER_DELETE", user["username"], user["role"], "deleted", user=ACTOR,
                            reason="Deleted from the command line")
    print(f"Deleted '{user['username']}'.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Manage FileGuardian dashboard accounts.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("add", help="create an account")
    p.add_argument("username")
    p.add_argument("--role", default="viewer", choices=auth.ROLES)
    p.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    p.set_defaults(func=cmd_add)

    sub.add_parser("list", help="list accounts").set_defaults(func=cmd_list)

    p = sub.add_parser("passwd", help="set a new password")
    p.add_argument("username")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(func=cmd_passwd)

    p = sub.add_parser("role", help="change an account's role")
    p.add_argument("username")
    p.add_argument("role", choices=auth.ROLES)
    p.set_defaults(func=cmd_role)

    p = sub.add_parser("delete", help="delete an account")
    p.add_argument("username")
    p.set_defaults(func=cmd_delete)

    args = parser.parse_args(argv)
    db.init_db()
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
