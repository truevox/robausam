import os
from pathlib import Path
import tempfile
import unittest
from src.robausam.disk_monitor import CAP,lower,grant_for,read_counters,oracle,fixtures,monitor,prove_rounding

ROOT=Path(__file__).resolve().parents[1]
SOURCE=(ROOT/'examples/disk-pressure/root.robau').read_text()

class DiskMonitorTests(unittest.TestCase):
	def test_source_and_grant_must_agree(self):
		b=lower(SOURCE)
		self.assertEqual(grant_for(b,'root=/')['capability'],CAP)
		for grant in (None,'other=/','root=relative','root=/tmp/../etc','root=/tmp/./etc'):
			with self.subTest(grant=grant),self.assertRaises(ValueError):grant_for(b,grant)
		for bad in (SOURCE.replace('resource root','resource /etc'),SOURCE.replace('90 percent','101 percent'),SOURCE.replace('Perform no other external action.','Write to disk.')):
			with self.subTest(source=bad),self.assertRaises(ValueError):lower(bad)
	def test_reject_before_sampling(self):
		calls=[]
		with self.assertRaises(ValueError):monitor(None,SOURCE,'wrong=/',reader=lambda g:calls.append(g))
		self.assertEqual(calls,[])
	def test_directory_descriptors_refuse_symlinks(self):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);(p/'real').mkdir();(p/'link').symlink_to(p/'real',target_is_directory=True);(p/'real'/'child').mkdir()
			b=lower(SOURCE)
			row=read_counters(grant_for(b,'root='+str(p/'real')))
			self.assertEqual(len(row),7);self.assertIsNotNone(oracle(row,90))
			for path in (p/'link',p/'link'/'child'):
				with self.assertRaises(OSError):read_counters(grant_for(b,'root='+str(path)))
	def test_reserved_space_threshold_and_zero(self):
		m=oracle([100,20,10,4096,100,10,10],90)
		self.assertEqual(m['bytes']['usage_basis_points'],8888)
		self.assertFalse(m['bytes']['pressure'])
		self.assertTrue(m['inodes']['pressure'])
		self.assertIsNone(oracle([0,0,0,1,0,0,0],90)['inodes']['pressure'])
		self.assertIsNone(oracle([10,5,6,1,10,5,5],90))
		self.assertEqual(len(fixtures(90)),265)
	@unittest.skipUnless(os.getenv('ROBAUSAM_Z3'),'requires actual solver')
	def test_rounding_threshold(self):
		for threshold in (1,90,95,100):self.assertEqual(prove_rounding(Path(os.environ['ROBAUSAM_Z3']),threshold)['result'],'unsat')
