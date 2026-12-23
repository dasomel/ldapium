"""Unit test of the pure reporting in scripts/lib/replication_sessionlog.py (#524)."""
import contextlib
import io
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'lib'))
import replication_sessionlog as tool  # noqa: E402


class FakeNode:
  def __init__(self, name, views):
    self.name, self.views = name, list(views)

  def entries(self):
    view = self.views.pop(0) if len(self.views) > 1 else self.views[0]
    # a value is the entryCSN, or (entryCSN, description)
    return {dn: {'entrycsn': (v[0],), 'description': (v[1],)} if isinstance(v, tuple) else {'entrycsn': (v,)}
            for dn, v in view.items()}

  def context_csn(self):
    return ()


def run(*nodes):
  out = io.StringIO()
  error = ''
  with contextlib.redirect_stdout(out):
    try:
      tool.check(SimpleNamespace(attempts=3, grace=0), list(nodes))
    except tool.Refused as refused:
      error = str(refused)
  return out.getvalue(), error


class CheckReport(unittest.TestCase):
  def test_stable_difference_and_missing_entry_advice(self):
    out, error = run(FakeNode('n1', [{b'cn=a': b'1'}]), FakeNode('n2', [{}]))
    self.assertIn('DIFFERS dn="cn=a"', out)
    self.assertIn('delete it on n1', out)
    self.assertIn('deleting on n2 returns "no such object"', out)
    self.assertIn('1 of 1 entries differ', error)

  def test_entry_still_changing_is_in_flight(self):
    out, error = run(FakeNode('n1', [{b'cn=a': b'2'}, {b'cn=a': b'3'}, {b'cn=a': b'4'}]),
                     FakeNode('n2', [{b'cn=a': b'1'}]))
    self.assertIn('IN FLIGHT dn="cn=a"', out)
    self.assertIn('writes are in progress', error)

  def test_new_entry_first_seen_on_one_node_is_in_flight(self):
    # steady writes: each read catches a different entry not yet replicated
    out, error = run(FakeNode('n1', [{b'cn=a': b'1'}, {b'cn=a': b'1', b'cn=b': b'2'},
                                     {b'cn=a': b'1', b'cn=b': b'2', b'cn=c': b'3'}]),
                     FakeNode('n2', [{}, {b'cn=a': b'1'}, {b'cn=a': b'1', b'cn=b': b'2'}]))
    self.assertIn('IN FLIGHT dn="cn=c"', out)
    self.assertNotIn('DIFFERS', out)
    self.assertIn('writes are in progress', error)

  def test_only_an_unchanged_difference_differs(self):
    out, error = run(FakeNode('n1', [{b'cn=a': b'1'}, {b'cn=a': b'1', b'cn=new': b'2'},
                                     {b'cn=a': b'1', b'cn=new': b'2'}]),
                     FakeNode('n2', [{}]))
    self.assertIn('DIFFERS dn="cn=a"', out)
    self.assertIn('IN FLIGHT dn="cn=new"', out)
    self.assertIn('(1 of them in flight)', error)

  def test_content_changing_under_one_entrycsn_is_in_flight(self):
    out, _ = run(FakeNode('n1', [{b'cn=a': (b'1', b'x')}, {b'cn=a': (b'1', b'y')}, {b'cn=a': (b'1', b'z')}]),
                 FakeNode('n2', [{b'cn=a': (b'1', b'old')}]))
    self.assertIn('IN FLIGHT dn="cn=a"', out)
    self.assertNotIn('DIFFERS', out)

  def test_control_characters_are_escaped(self):
    out, _ = run(FakeNode('n1', [{b'cn=\x1b[31m\n': b'1'}]), FakeNode('n2', [{}]))
    self.assertNotIn('\x1b', out)
    self.assertIn('cn=\\x1b[31m\\n', out)


if __name__ == '__main__':
  unittest.main()
