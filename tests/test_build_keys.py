import hashlib
import unittest
from dataclasses import replace
from src.robausam.build_keys import Block, plan, changes, artifact_matches


class BuildKeysTests(unittest.TestCase):
	def setUp(self):
		self.blocks = [Block('read', {'read': 'csv'}, {'out': 'rows'}, tests=['read fixture']), Block('validate', {'rule': 'positive'}, {'in': 'rows', 'out': 'rows'}, tests=['positive fixture']), Block('save', {'save': 'sqlite'}, {'in': 'rows'}, tests=['save fixture']), Block('glue', {'steps': ['read', 'validate', 'save']}, {'in': 'path'}, ('read', 'validate', 'save'), frozenset({'read', 'validate', 'save'})), Block('inlined', {'inline': 'validate'}, {}, ('validate',))]
		self.base = self.make(self.blocks)

	def make(self, blocks, toolchain='python-v1', verification_policy='policy-v1', integration_tests='integration-v1'):
		return plan(blocks, toolchain=toolchain, verification_policy=verification_policy, integration_tests=integration_tests)

	def test_unchanged(self):
		self.assertEqual(self.base, self.make(list(reversed(self.blocks))))
		self.assertEqual(changes(self.base, self.base)['build'], [])

	def test_local_change_relink_not_regenerate(self):
		b = self.blocks.copy(); b[1] = replace(b[1], ir={'rule': 'nonnegative'})
		c = changes(self.base, self.make(b))
		self.assertEqual(c['build'], ['inlined', 'validate'])
		self.assertEqual(c['unit_verification'], ['inlined', 'validate'])
		self.assertEqual(c['integration'], ['glue', 'inlined', 'validate'])

	def test_contract_change_invalidates_callers(self):
		b = self.blocks.copy(); b[1] = replace(b[1], contract={'in': 'rows', 'out': 'report'})
		self.assertEqual(changes(self.base, self.make(b))['build'], ['glue', 'inlined', 'validate'])

	def test_test_only_change(self):
		b = self.blocks.copy(); b[1] = replace(b[1], tests=['new fixture'])
		c = changes(self.base, self.make(b))
		self.assertEqual(c['build'], [])
		self.assertEqual(c['unit_verification'], ['validate'])
		self.assertEqual(c['integration'], ['glue', 'inlined', 'validate'])

	def test_policy_and_toolchain(self):
		c = changes(self.base, self.make(self.blocks, verification_policy='policy-v2'))
		self.assertEqual(c['build'], []); self.assertEqual(len(c['unit_verification']), 5)
		self.assertEqual(len(changes(self.base, self.make(self.blocks, toolchain='python-v2'))['build']), 5)

	def test_integration_only(self):
		c = changes(self.base, self.make(self.blocks, integration_tests='integration-v2'))
		self.assertEqual(c['build'], []); self.assertEqual(c['unit_verification'], []); self.assertEqual(len(c['integration']), 5)

	def test_transitive_dependency(self):
		blocks = self.blocks + [Block('outer', {}, {}, ('glue',), frozenset({'glue'}))]
		b = blocks.copy(); b[1] = replace(b[1], ir={'rule': 'nonnegative'})
		c = changes(self.make(blocks), self.make(b))
		self.assertNotIn('outer', c['build']); self.assertIn('outer', c['integration'])

	def test_invalid_graph(self):
		for blocks in ([Block('a', {}, {}, ('a',))], [Block('a', {}, {}, ('missing',))], [Block('a', {}, {}), Block('a', {}, {})], [Block('a', {}, {}, (), frozenset({'missing'}))]):
			with self.subTest(blocks=blocks), self.assertRaises(ValueError): self.make(blocks)

	def test_integrity(self):
		h = hashlib.sha256(b'good').hexdigest()
		self.assertTrue(artifact_matches(b'good', h)); self.assertFalse(artifact_matches(b'bad', h))

if __name__ == '__main__': unittest.main()
