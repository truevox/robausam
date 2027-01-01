"""Single repair using real Z3 counterexample; no target reference exposed."""
import argparse,json,shlex,subprocess
from pathlib import Path
from probe import SERVO,tasks

def main():
	p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--evaluation',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();r=json.loads(a.evaluation.read_text());c=next(x for x in r['rows'] if x['id']=='implication');assert c['status']=='contract_incompatible';ob=c['compatibility']['obligations'][-1];assert ob['name']=='postcondition_implication' and ob['result']=='sat';t=next(t for t in tasks() if t['id']=='implication');t['user']+='\nYour previous expression '+repr(c['proposal'])+' violated the postcondition. Z3 produced this witness (x0=a, x1=b, y0=actual result): '+ob['witness']+'. Produce a corrected expression satisfying the original contract.'
	cmd=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',a.host,'timeout --signal=TERM --kill-after=5 65 python3 -u -c '+shlex.quote(SERVO)]
	proc=subprocess.run(cmd,input=json.dumps({'tasks':[t]}),capture_output=True,text=True,timeout=75,check=True);events=[json.loads(line) for line in proc.stdout.splitlines()];a.out.write_text(json.dumps({'model':'servo-repair','mode':'one Z3 counterexample-guided retry','original':c['proposal'],'counterexample':ob['witness'],'events':events},indent=2)+'\n');print(json.dumps(events,indent=2))
if __name__=='__main__':main()
