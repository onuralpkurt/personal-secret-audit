import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]/"src"))
from personal_secret_audit.scanner import load_config,scan
class ScannerTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def put(self,rel,data):
  p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data if isinstance(data,bytes) else data.encode());return p
 def test_detect_redacted(self):
  self.put("app.py","api_key = 'synthetic_value_123456789abcdef'\n");fs=scan(self.root);self.assertEqual(len(fs),1);self.assertEqual(fs[0].rule,"generic-api-key-assignment");self.assertNotIn("synthetic_value",str(fs))
 def test_types(self):
  self.put("x.txt","AKIA1234567890ABCDEF\npassword = 'synthetic-password-value'\n-----BEGIN PRIVATE KEY-----");codes={f.rule for f in scan(self.root)};self.assertTrue({"aws-access-key-id","password-assignment","private-key"}<=codes)
 def test_skip_git_binary_large_symlink(self):
  (self.root/".git").mkdir();(self.root/".git/hidden").write_text("api_key='synthetic_value_1234567890'");self.put("binary",b"\0api_key='synthetic_value_1234567890'");self.put("large","x"*100);self.put("real","api_key='synthetic_value_1234567890'");(self.root/"link").symlink_to(self.root/"real");fs=scan(self.root,max_file_bytes=50);self.assertEqual([x.path for x in fs],["real"])
 def test_allowlists(self):
  self.put("safe/config.txt","api_key='synthetic_value_1234567890'");self.put("other.txt","api_key='synthetic_value_1234567890'");self.assertEqual(scan(self.root,config={"allow_paths":["safe/*"],"allow_rules":["generic-api-key-assignment"]}),[])
 def test_max_files_and_config(self):
  self.put("a","api_key='synthetic_value_1234567890'");self.put("b","api_key='synthetic_value_1234567890'");self.assertLessEqual(len(scan(self.root,max_files=1)),1);p=self.root/"cfg.json";p.write_text(json.dumps({"allow_paths":["x"]}));self.assertEqual(load_config(p)["allow_paths"],["x"]);p.write_text('{"bad":true}');self.assertRaises(ValueError,load_config,p)
if __name__=="__main__":unittest.main()
