s=$1; python3 -I - "$s" "$(cd "$(dirname "$0")/.." && pwd)/" <<'P'
import sys,zipfile,tarfile,subprocess,os,shutil
s=sys.argv[1]; r=sys.argv[2]
z=zipfile.ZipFile(r+'raw/attack.zip')
t=tarfile.open(fileobj=z.open(f'SocialNetwork-attack-data/scenario{s}.tar.gz'),mode='r|gz')
P=[]
for m in t:
    if m.isfile() and 'sysdig' in m.name:
        q=m.name.split('/'); o=r+'cnt/s%s.%s.%s.%s.%s.gz'%(s,q[2],q[3][-1],q[4],q[5][-11:-8]); 
        if os.path.exists(o): continue
        tmp=r+'tmp/'+os.path.basename(o)+'.zip'; shutil.copyfileobj(t.extractfile(m),open(tmp,'wb'),1<<20)
        subprocess.run(['sh',r+'code/conv.sh',tmp,o],check=True); os.remove(tmp); print(o,flush=True)
P
