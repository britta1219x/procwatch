"""Exercise fresh install paths without loading existing credentials or data."""
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

import console_auth
import ingest_tokens
import init_ingest
import server


class FirstRunTest(unittest.TestCase):
    def test_bootstrap_is_one_time(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / 'private'
            store = private / 'ingest-tokens.json'
            token = secrets.token_urlsafe(36)
            with self.assertRaises(ValueError):
                init_ingest.initialize('short', store)
            init_ingest.initialize(token, store)
            self.assertTrue(ingest_tokens.match(token, store))
            self.assertNotIn(token, store.read_text())
            with self.assertRaises(FileExistsError):
                init_ingest.initialize(secrets.token_urlsafe(36), store)
            self.assertTrue(ingest_tokens.match(token, store))

    def test_empty_database_and_accounts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            accounts = root / 'private' / 'console-accounts.json'
            console_auth.save_user(accounts, 'admin', 'admin', secrets.token_urlsafe(32))
            self.assertIn('admin', console_auth.read_accounts(accounts)[0]['users'])
            with patch.object(server, 'DB', root / 'data' / 'procwatch.db'):
                server.init_db()
                with server.connect() as conn:
                    self.assertEqual(conn.execute('SELECT DISTINCT source FROM events').fetchall(),
                                     [('demo',)])
