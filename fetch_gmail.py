"""
fetch_gmail.py  -  pull recent emails from ONE Gmail account into .eml files
                   so PhishLens can triage a real inbox.

This talks to Gmail over IMAP. It reads your mailbox; it never sends, deletes,
or changes anything. Standard library only (imaplib is built in).

------------------------------------------------------------------------------
ONE-TIME GMAIL SETUP  (required - a normal password will NOT work)
------------------------------------------------------------------------------
1. Turn on 2-Step Verification:  https://myaccount.google.com/security
2. Create an "App password":     https://myaccount.google.com/apppasswords
   - Pick "Mail" / "Other", name it "PhishLens".
   - Google gives you a 16-character code like  abcd efgh ijkl mnop
3. Use THAT code below, not your real Gmail password.
   (An app password only allows reading mail via IMAP and can be revoked
   any time from the same page. This is the account-owner giving consent -
   the only legitimate way for a program to read an inbox.)

------------------------------------------------------------------------------
RUN
------------------------------------------------------------------------------
    python fetch_gmail.py

    # or pass options:
    python fetch_gmail.py --user you@gmail.com --folder inbox_dump --limit 30
    python fetch_gmail.py --mailbox "[Gmail]/Spam" --limit 50

Then triage everything it downloaded:
    python -m phishlens.cli --dir inbox_dump
------------------------------------------------------------------------------
"""
from __future__ import annotations
import argparse
import email
import getpass
import imaplib
import os
import re
import sys
from email.header import decode_header, make_header

IMAP_HOST = "imap.gmail.com"
IMAP_PORT = 993


def _decode_subject(raw_subject) -> str:
    """Turn any Subject header (plain, Header object, or MIME-encoded like
    =?UTF-8?B?...?=) into a plain readable string. Never raises."""
    if raw_subject is None:
        return ""
    try:
        return str(make_header(decode_header(str(raw_subject))))
    except Exception:
        return str(raw_subject)


def _safe_name(raw_subject, uid: str) -> str:
    """Make a filesystem-safe .eml filename from the subject."""
    subject = _decode_subject(raw_subject) or "no-subject"
    # keep only safe ASCII chars; emojis / non-latin subjects collapse away
    subject = re.sub(r"[^A-Za-z0-9._ -]", "", subject).strip()[:50] or "email"
    return f"{uid}_{subject}.eml".replace(" ", "_")


def _connect(user, password):
    """Log in and return the IMAP connection, or None on failure."""
    print(f"Connecting to {IMAP_HOST} as {user} ...")
    M = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT)
    try:
        M.login(user, password)
    except imaplib.IMAP4.error as e:
        print("\nLOGIN FAILED.", e)
        print("Most common cause: you used your real password instead of a 16-char")
        print("App password, or 2-Step Verification is off. See the setup notes at")
        print("the top of this file.")
        return None
    return M


def list_mailboxes(user, password):
    """Print the mailbox names available on the account, then exit."""
    M = _connect(user, password)
    if M is None:
        return 1
    status, boxes = M.list()
    print("\nAvailable mailboxes (use the name in quotes with --mailbox):\n")
    for b in boxes or []:
        line = b.decode(errors="replace") if isinstance(b, bytes) else str(b)
        # each line looks like:  (\HasNoChildren) "/" "[Gmail]/All Mail"
        name = line.split(' "/" ')[-1].strip()
        print(f"  {name}")
    M.logout()
    return 0


def fetch(user, password, mailbox, limit, out_dir):
    os.makedirs(out_dir, exist_ok=True)

    M = _connect(user, password)
    if M is None:
        return 1

    # IMAP needs mailbox names that contain spaces (e.g. "[Gmail]/All Mail")
    # wrapped in double quotes, or the server can't parse the command.
    quoted = mailbox if mailbox.startswith('"') else f'"{mailbox}"'
    # readonly=True  ->  we never modify the mailbox
    status, _ = M.select(quoted, readonly=True)
    if status != "OK":
        print(f"Could not open mailbox {mailbox!r}. Try 'INBOX', '[Gmail]/Spam',")
        print("or '[Gmail]/All Mail'. Run with --list to see available mailboxes.")
        M.logout()
        return 1

    status, data = M.search(None, "ALL")
    if status != "OK":
        print("Search failed.")
        M.logout()
        return 1

    ids = data[0].split()
    if not ids:
        print("Mailbox is empty.")
        M.logout()
        return 0

    # newest `limit` messages (IMAP ids are oldest-first)
    ids = ids[-limit:]
    print(f"Downloading {len(ids)} message(s) from {mailbox} into '{out_dir}/' ...")

    saved = 0
    for num in reversed(ids):          # newest first
        try:
            status, msg_data = M.fetch(num, "(RFC822)")
            if status != "OK" or not msg_data or not msg_data[0]:
                continue
            raw = msg_data[0][1]
            try:
                subject = email.message_from_bytes(raw).get("Subject", "")
            except Exception:
                subject = ""
            fname = _safe_name(subject, num.decode())
            with open(os.path.join(out_dir, fname), "wb") as f:
                f.write(raw)
            saved += 1
        except Exception as e:
            # one bad message must not abort the whole download
            print(f"  (skipped message {num.decode()}: {e})", file=sys.stderr)

    M.close()
    M.logout()
    print(f"\nDone. Saved {saved} email(s) to '{out_dir}/'.")
    print(f"Now run:  python -m phishlens.cli --dir {out_dir}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Download Gmail messages as .eml for PhishLens")
    ap.add_argument("--user", help="your Gmail address (asked if omitted)")
    ap.add_argument("--mailbox", default="INBOX",
                    help="mailbox to read: INBOX (default) or '[Gmail]/Spam'")
    ap.add_argument("--limit", type=int, default=20,
                    help="how many recent messages to fetch (default 20)")
    ap.add_argument("--folder", default="inbox_dump",
                    help="local folder to save .eml files into (default inbox_dump)")
    ap.add_argument("--list", action="store_true",
                    help="just list the account's mailbox names, then exit")
    args = ap.parse_args(argv)

    user = args.user or input("Gmail address: ").strip()
    password = getpass.getpass("App password (hidden): ").strip()
    if not user or not password:
        print("Both address and app password are required.", file=sys.stderr)
        return 2

    if args.list:
        return list_mailboxes(user, password)

    return fetch(user, password, args.mailbox, args.limit, args.folder)


if __name__ == "__main__":
    raise SystemExit(main())
