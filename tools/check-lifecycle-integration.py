# Copyright (C) 2026 DiamaneOS
# SPDX-License-Identifier: Apache-2.0
"""Compile the actual consumer and framework receipt against controlled delivery endpoints."""
from pathlib import Path
import argparse,subprocess
p=argparse.ArgumentParser()
p.add_argument('--virt-root',required=True)
p.add_argument('--out',required=True)
p.add_argument('--javac',default='javac')
p.add_argument('--java',default='java')
a=p.parse_args();san=Path(__file__).resolve().parent.parent;virt=Path(a.virt_root).resolve();out=Path(a.out).resolve();(out/'classes').mkdir(parents=True,exist_ok=True)
paths=[san/'test/host/de/diamaneos/sanitizer/HostChecks.java',*sorted((san/'test/integration').rglob('*.java')),virt/'libs/framework-virtualization/src/android/system/virtualmachine/VmLifecycle.java',virt/'libs/framework-virtualization/tests/lifecycle/src/android/system/virtualizationservice/VirtualMachineLifecycleOutcome.java']
sourcepath=':'.join(str(san/path) for path in ['java','test/host','test/host/stubs','test/integration'])
with (out/'compile.txt').open('w') as log:result=subprocess.run([a.javac,'--release','21','-nowarn','-d',str(out/'classes'),'-sourcepath',sourcepath,*map(str,paths)],stdout=log,stderr=subprocess.STDOUT)
if result.returncode:print((out/'compile.txt').read_text());raise SystemExit(result.returncode)
result=subprocess.run([a.java,'-cp',str(out/'classes'),'de.diamaneos.sanitizer.StartRecoveryChecks'],capture_output=True,text=True);(out/'run.txt').write_text(result.stdout+result.stderr);print(result.stdout);raise SystemExit(result.returncode)
