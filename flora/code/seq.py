"""Six-call sequences of every run, from the published archives. usage: seq.py attack|val scenario"""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import sys,os,tarfile,zipfile,subprocess,re,time,shutil,numpy as np
kind,s=sys.argv[1:3]; R=HOME
F=zipfile.ZipFile(R+'raw/attack.zip').open(f'SocialNetwork-attack-data/scenario{s}.tar.gz') if kind=='attack' else open(f'{R}val/SocialNetwork-validation-data/scenario{s}.tar.gz','rb')
t=tarfile.open(fileobj=F,mode='r|gz',bufsize=1<<20); part={}
for m in t:
    if not(m.isfile() and 'sysdig' in m.name and m.name.endswith('.zip')): continue
    rep=re.search(r'collection-(\d)',m.name)[1]; node=re.search(r'node(\d)',m.name)[1]; c=re.search(r'CVE-\d+-\d+',m.name); key=f's{s}.{c[0] if c else "NONE"}.{rep}'; q=part.get((key,node),0); part[key,node]=q+1
    o=f'{R}seq/{key}.node{node}.{q}'; w=f'{R}win/{key}.npz'
    if os.path.exists(o+'.gz') or not os.path.exists(w): print('skip',m.name,flush=True); continue
    b=time.time(); tmp=f'/dev/shm/sq{kind}{s}.zip'; shutil.copyfileobj(t.extractfile(m),open(tmp,'wb'),1<<20)
    r=subprocess.run(f'unzip -p {tmp} | {R}ngram {float(np.load(w)["t0"])} {o} && gzip -1 {o}',shell=True,capture_output=True,text=True); os.remove(tmp); print(key,node,q,r.stdout.strip(),r.stderr[-200:],round(time.time()-b),'s',flush=True)
