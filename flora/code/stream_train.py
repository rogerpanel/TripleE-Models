"""Stream the attack-free training archive with parallel range requests; nothing large is written to disk."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import io,zlib,zipfile,tarfile,subprocess,urllib.request,gzip,os,time
from concurrent.futures import ThreadPoolExecutor
U='https://zenodo.org/api/records/10655126/files/SocialNetwork-training-data.zip/content'; B=16<<20; R=HOME
def get(a,b):
    for t in range(9):
        try:
            d=urllib.request.urlopen(urllib.request.Request(U,headers={'Range':f'bytes={a}-{b}'}),timeout=90).read()
            if len(d)==b-a+1: return d
        except Exception: pass
        time.sleep(2+2*t)
    raise IOError(a)
N=int(urllib.request.urlopen(urllib.request.Request(U,headers={'Range':'bytes=0-0'})).headers['Content-Range'].split('/')[1])
class S(io.RawIOBase):
    def __init__(s): s.p=0; s.ex=ThreadPoolExecutor(10); s.f={}
    def readable(s): return True
    def seekable(s): return True
    def tell(s): return s.p
    def seek(s,o,w=0): s.p=o if w==0 else s.p+o if w==1 else N+o; return s.p
    def readinto(s,b):
        if s.p>=N: return 0
        k=s.p//B; far=12 if len(s.f)>1 or k in s.f else 1
        for j in range(k,k+far):
            if j*B<N and j not in s.f: s.f[j]=s.ex.submit(get,j*B,min(N,(j+1)*B)-1)
        for j in [j for j in s.f if j<k]: s.f.pop(j)
        d=s.f[k].result(); o=s.p-k*B; n=min(len(b),len(d)-o); b[:n]=d[o:o+n]; s.p+=n; return n
z=zipfile.ZipFile(io.BufferedReader(S(),1<<20)); t=tarfile.open(fileobj=z.open('SocialNetwork-training-data/collection-1.tar.gz'),mode='r|gz')
AWK=open(R+'code/conv.sh').read().split("mawk '")[1].split("' | sort")[0]
for m in t:
    if not m.isfile(): continue
    n=m.name.replace('/','__'); print(m.name,m.size//1000000,'MB',time.strftime('%H:%M:%S'),flush=True)
    if 'sysdig' in m.name or 'events' in m.name:
        o=R+'cnt_train/'+n+'.gz'
        if os.path.exists(o): continue
        f=t.extractfile(m); p=subprocess.Popen(['mawk',AWK],stdin=subprocess.PIPE,stdout=open(o[:-3],'wb'),env={'LC_ALL':'C','PATH':os.environ['PATH']})
        h=f.read(30); assert h[:4]==b'PK\x03\x04' and h[8]==8; f.read(int.from_bytes(h[26:28],'little')+int.from_bytes(h[28:30],'little'))
        z1=zlib.decompressobj(-15); k=0                          # one member per file, inflated on the fly
        while not z1.eof and (c:=f.read(1<<20)):
            p.stdin.write(z1.decompress(c)); k+=1
            if k%500==0: print('  ',k,'MB read',time.strftime('%H:%M:%S'),flush=True)
        p.stdin.close(); p.wait(); print('  done',z1.eof,flush=True)
    elif m.size<30e6: open(R+'train_meta/'+n,'wb').write(t.extractfile(m).read())
