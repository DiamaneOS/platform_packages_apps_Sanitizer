import pathlib, subprocess, sys, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parent
SCRIPT=pathlib.Path(sys.argv.pop(1)).resolve() if len(sys.argv)>1 and not sys.argv[1].startswith('-') else pathlib.Path(__file__).with_name('check-api-copies.sh')
LEGACY="--legacy" in sys.argv
if LEGACY:sys.argv.remove("--legacy")
class ApiCopies(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=ROOT)
  self.p=pathlib.Path(self.tmp.name)
  for group in ['original','framework','media']:
   (self.p/group).mkdir()
   for name in ['A.aidl','B.java']:(self.p/group/name).write_text(name+'\n')
 def tearDown(self):self.tmp.cleanup()
 def run_check(self):
  files=lambda d:sorted(str(x) for x in (self.p/d).iterdir())
  return subprocess.run(['bash',str(SCRIPT),str(self.p/'out.java'),*files('original'),'--',*files('media'),*([] if LEGACY else ['--']),*files('framework')],capture_output=True,text=True)
 def test_complete(self):self.assertEqual(0,self.run_check().returncode)
 def test_one_consumer_cannot_mask_missing_member(self):
  (self.p/'framework/A.aidl').unlink()
  self.assertNotEqual(0,self.run_check().returncode)
 def test_empty_consumer(self):
  for f in (self.p/'framework').iterdir():f.unlink()
  self.assertNotEqual(0,self.run_check().returncode)
 def test_drift(self):
  (self.p/'media/B.java').write_text('drift')
  self.assertNotEqual(0,self.run_check().returncode)
 def test_extra(self):
  (self.p/'framework/C.aidl').write_text('extra')
  self.assertNotEqual(0,self.run_check().returncode)
 def test_extra_in_first_consumer(self):
  (self.p/'media/C.aidl').write_text('extra')
  self.assertNotEqual(0,self.run_check().returncode)
 def test_duplicate(self):
  (self.p/'framework/duplicate').mkdir()
  (self.p/'framework/duplicate/A.aidl').write_text('A.aidl\n')
  args=['bash',str(SCRIPT),str(self.p/'out.java'),*[str(x) for x in (self.p/'original').iterdir()],'--',str(self.p/'framework/A.aidl'),str(self.p/'framework/B.java'),str(self.p/'framework/duplicate/A.aidl')]
  self.assertNotEqual(0,subprocess.run(args,capture_output=True).returncode)
unittest.main()
