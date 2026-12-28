"""Isolated SQLite tests using only schema text from the installed Hermes source."""
import asyncio
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest
from unittest import mock
import bridge as b

class SQLiteReadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hermes-readonly-')
        self.root = Path(self.temp.name)
        base_patch = mock.patch.object(b, "BASE", self.root / "bridge")
        base_patch.start()
        self.addCleanup(base_patch.stop)
        self.old = b.PROFILES
        b.PROFILES = self.root
        schema_path = Path('/home/ubuntu/.hermes/hermes-agent/persistence/sqlite/_schema_ddl.py')
        if not schema_path.exists():
            schema_path = Path('/home/ubuntu/.hermes/hermes-agent/hermes_state_common.py')
        schema = schema_path.read_text()
        self.ddl = [re.search(r'CREATE TABLE IF NOT EXISTS '+t+r'\s*\(.*?\n\s*\);', schema, re.S).group() for t in ('sessions','messages')]
        self.db = self.profile('alpha')
        self.session('root', title='Bot Chat', hidden=1, end_reason='compression')
        self.session('tip', parent_session_id='root', title='Bot Chat', hidden=1)
        self.session('ordinary', title='Other')
        self.session('secret', title='Private', hidden=1)
        self.session('archived', title='Old', archived=1)
        self.msg('root','user','first')
        self.msg('tip','assistant','second')
        self.db.commit()

    def tearDown(self):
        self.db.close()
        b.PROFILES = self.old
        self.temp.cleanup()

    def profile(self, name):
        home = self.root / name
        home.mkdir()
        (home/'config.yaml').write_text('synthetic')
        db = sqlite3.connect(home/'state.db')
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA wal_autocheckpoint=0')
        for ddl in self.ddl: db.execute(ddl)
        db.commit()
        return db

    def session(self, sid, **kw):
        row = dict(id=sid, source='cli', started_at=1, **kw)
        self.db.execute('INSERT INTO sessions ('+','.join(row)+') VALUES ('+','.join('?'*len(row))+')',tuple(row.values()))

    def msg(self, sid, role, content):
        self.db.execute('INSERT INTO messages (session_id,role,content,timestamp) VALUES (?,?,?,?)',(sid,role,content,1))

    def call(self, coroutine): return asyncio.run(coroutine)

    def test_listing_and_pagination(self):
        p = self.call(b.list_conversations('alpha',limit=2))
        self.assertTrue(p['has_more'])
        rows = p['conversations'] + self.call(b.list_conversations('alpha',offset=2))['conversations']
        ids = [r['id'] for r in rows]
        self.assertEqual(set(ids),{'root','tip','ordinary','archived'})
        self.assertEqual(len(ids),len(set(ids)))
        self.assertEqual(self.call(b.list_conversations('alpha',include_hidden=True))['code'],'unsupported')

    def test_lineage_wal_and_pagination(self):
        p = self.call(b.read_conversation('alpha','tip',limit=1))
        self.assertEqual(p['lineage'],['root','tip'])
        self.assertEqual([m['content'] for m in p['messages']],['first'])
        self.assertTrue(p['has_more'])
        self.msg('tip','user','committed while writer active')
        self.db.commit()
        p = self.call(b.read_conversation('alpha','tip',limit=2,offset=1))
        self.assertEqual([m['content'] for m in p['messages']],['second','committed while writer active'])
        self.assertEqual(p['total'],3)
        self.assertFalse(p['has_more'])
        p = self.call(b.read_conversation('alpha','tip',limit=2,order='latest'))
        self.assertEqual([m['content'] for m in p['messages']],['second','committed while writer active'])

    def test_no_record_or_sidecar_changes(self):
        home = self.root/'alpha'
        records = (tuple(self.db.execute('SELECT * FROM sessions ORDER BY id')),tuple(self.db.execute('SELECT * FROM messages ORDER BY id')))
        names = {p.name for p in home.iterdir()}
        def hashes(): return {s:hashlib.sha256((home/('state.db'+s)).read_bytes()).hexdigest() for s in ('','-wal','-shm')}
        before = hashes()
        with mock.patch.object(b,'_api',side_effect=AssertionError('gateway called')):
            self.call(b.list_conversations('alpha'))
            self.call(b.read_conversation('alpha','tip'))
        self.assertEqual(before,hashes())
        self.assertEqual(names,{p.name for p in home.iterdir()})
        self.assertEqual(records,(tuple(self.db.execute('SELECT * FROM sessions ORDER BY id')),tuple(self.db.execute('SELECT * FROM messages ORDER BY id'))))
        self.assertFalse((home/'.env').exists())

    def test_isolation_and_symlinks(self):
        other = self.profile('beta')
        try: self.assertEqual(self.call(b.read_conversation('beta','tip'))['code'],'session_not_found')
        finally: other.close()
        home = self.root/'gamma'; home.mkdir(); (home/'config.yaml').write_text('synthetic')
        os.symlink(self.root/'alpha'/'state.db',home/'state.db')
        with self.assertRaises(b.BridgeError): self.call(b.read_conversation('gamma','tip'))

    def test_ambiguous_lineage_blocked(self):
        self.session('child2',parent_session_id='root'); self.db.commit()
        with self.assertRaises(b.BridgeError): self.call(b.read_conversation('alpha','root'))

    def test_multiple_candidates_latest_roles_and_empty(self):
        self.session('other-chat', title='Bot Chat', hidden=1)
        self.session('empty', title='Empty')
        self.msg('tip', 'user', 'latest question')
        self.msg('tip', 'assistant', 'latest answer')
        self.db.commit()
        listing = self.call(b.list_conversations('alpha'))
        candidates = [r['id'] for r in listing['conversations'] if r['title'] == 'Bot Chat']
        self.assertEqual(set(candidates), {'root', 'tip', 'other-chat'})
        self.assertIn('candidates', listing['note'])
        result = self.call(b.read_conversation('alpha', 'tip', limit=2, order='latest'))
        self.assertEqual([(m['role'], m['content']) for m in result['messages']],
                         [('user', 'latest question'), ('assistant', 'latest answer')])
        empty = self.call(b.read_conversation('alpha', 'empty'))
        self.assertEqual((empty['messages'], empty['total'], empty['has_more']), ([], 0, False))

    def test_compression_copies_are_disclosed(self):
        self.msg('tip', 'user', 'first')
        self.db.commit()
        result = self.call(b.read_conversation('alpha', 'root'))
        self.assertEqual([m['content'] for m in result['messages']], ['first', 'second'])
        self.assertTrue(result.get('deduplicated'))
        self.assertIn('deduplicated', result['note'])

    def test_missing_wal_sidecars_do_not_get_created(self):
        db = self.profile('closed')
        db.close()
        home = self.root / 'closed'
        before = {p.name for p in home.iterdir()}
        with self.assertRaises(b.BridgeError):
            self.call(b.list_conversations('closed'))
        self.assertEqual(before, {p.name for p in home.iterdir()})

    def test_schema_change_fails_closed(self):
        home = self.root / 'oldschema'
        home.mkdir()
        (home / 'config.yaml').write_text('synthetic')
        db = sqlite3.connect(home / 'state.db')
        db.execute('CREATE TABLE sessions (id TEXT)')
        db.commit()
        db.close()
        with self.assertRaises(b.BridgeError):
            self.call(b.list_conversations('oldschema'))
        self.assertFalse((home / '.env').exists())

    def test_locked_database_fails_without_writing(self):
        home = self.root / 'locked'
        home.mkdir()
        (home / 'config.yaml').write_text('synthetic')
        db = sqlite3.connect(home / 'state.db')
        for ddl in self.ddl:
            db.execute(ddl)
        db.commit()
        db.execute('BEGIN EXCLUSIVE')
        try:
            before = {p.name for p in home.iterdir()}
            with self.assertRaises(b.BridgeError):
                self.call(b.list_conversations('locked'))
            self.assertEqual(before, {p.name for p in home.iterdir()})
        finally:
            db.rollback()
            db.close()

    def test_clipping(self):
        self.msg('ordinary','user','x'*(b.MAX_MESSAGE_CHARS+20)); self.db.commit()
        p = self.call(b.read_conversation('alpha','ordinary'))
        self.assertTrue(p['truncated'])
        self.assertTrue(p['messages'][0]['truncated'])
        self.assertLessEqual(len(p['messages'][0]['content']),b.MAX_MESSAGE_CHARS)

if __name__ == '__main__': unittest.main()
