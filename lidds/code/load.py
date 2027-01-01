"""LID-DS small files -> arrays per 5 s window."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import glob,gzip,json,os,numpy as np,pickle
from multiprocessing import Pool
R=HOME; W=5
def one(f):
    r=json.load(gzip.open(f)); m=r.get('meta') or {}; s=r.get('sc') or {}
    if not s.get('first'): return dict(path=r['path'],empty=True)
    t0=int(s['first'])/1e9; t1=int(s['last'])/1e9; T=int((t1-t0)//W)+1; c={}
    ex=[(e['absolute'],e['name'],e['source']) for e in m['time']['exploit']]
    for t,p,k,n,e in r['counts']: j=min(max(int((t+.5-t0)//W),0),T-1); a=c.setdefault((j,k),[0,0]); a[0]+=n; a[1]+=e
    sec=np.zeros((int(t1)-int(t0)+1,2)); 
    for t,p,k,n,e in r['counts']: 0<=t-int(t0)<len(sec) and sec.__setitem__((t-int(t0),0),sec[t-int(t0),0]+n)
    net=r.get('net') or {}
    if isinstance(net,dict):
        for t,n in net.get('packets',[]):
            if 0<=t-int(t0)<len(sec): sec[t-int(t0),1]=n
    return dict(path=r['path'],scen=r['path'].split('/')[0],part='/'.join(r['path'].split('/')[1:-1]),t0=t0,len=t1-t0,T=T,c=c,ex=ex,exploit=m['exploit'],rt=m.get('recording_time'),warm=m['time']['warmup_end']['absolute'],net0=net.get('first') if isinstance(net,dict) else None,sec=sec,skip=s['skipped'],ps=len(s['program_starts']))
if __name__=='__main__':
    with Pool(4) as p: D=p.map(one,sorted(glob.glob(R+'d/*/*.gz')),chunksize=40)
    pickle.dump(D,__import__('gzip').open(R+'all.pkl.gz','wb')); import collections
    print(len(D),'empty',sum('empty' in d for d in D)); D=[d for d in D if 'empty' not in d]
    for k,n in sorted(collections.Counter((d['scen'],d['part'],d['exploit']) for d in D).items()): 
        q=[d for d in D if (d['scen'],d['part'],d['exploit'])==k]; print(*k,n,'h',round(sum(d['len'] for d in q)/3600,2),'len',np.percentile([d['len'] for d in q],[5,50,95]).round(1),'with execve',sum(any(a[1] in('execve','execveat') for a in d['c']) for d in q),'dates',len({int(d['t0']//86400) for d in q}),'skip',sum(d['skip'] for d in q))
