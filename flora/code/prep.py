"""Counts per second -> 5 s windows per container. Every array is one run; nothing here looks at detection scores."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import glob,gzip,os,sys,re,collections,json
import numpy as np, pandas as pd
R=HOME; W=5
def interval(txt):
    m=re.search(r'^(\d{10})(\d{9})?;(\d{10})(\d{9})?\s*\n(\S+)',txt,re.M)
    if not m: return None
    a=int(m[1])+(int(m[2])/1e9 if m[2] else 0); b=int(m[3])+(int(m[4])/1e9 if m[4] else 1); return a,b,m[5]
def run(key):
    s,cve,rep=key; D=[]
    for f in sorted(glob.glob(f'{R}cnt/{s}.{cve}.{rep}.node?.*.gz')):
        d=pd.read_csv(f,sep=' ',names=['t','c','k','n','e'],dtype={'t':np.int64,'n':np.int64,'e':np.int64}); d['node']=f.split('.node')[1][0]; D.append(d)
    d=pd.concat(D); d=d[d.c.str.startswith('k8s_')]; d['c']=d.c.str.split('_').str[2]
    p=f"{R}t/scenario{s[1]}/plain_workload/"+(f"{cve}/collection-{rep}" if cve!='NONE' else f"collection-{rep}")
    g=glob.glob(p+'/30min_attack*'); iv=interval(open(g[0]).read()) if g else None
    q=glob.glob(p+'/*attack_data_*/*transactions.csv'); q=[x for x in q if 'warmup' not in x]
    if not q: return d,iv,pd.DataFrame(dict(t=pd.Series(dtype=np.int64),duration=pd.Series(dtype=float),success=pd.Series(dtype=str))),None      # no request log published for this run
    q=q[0]; cl=pd.read_csv(q); cl['t']=pd.to_datetime(cl.start_time).astype('datetime64[s]').astype(np.int64)
    if cve=='NONE': cl['t']-=3600                                   # local summer time in June (WEST), UTC otherwise
    st=None
    return d,iv,cl[['t','duration','success']],st
def keys():
    K=sorted({tuple(os.path.basename(f).split('.')[:3]) for f in glob.glob(R+'cnt/*.gz')}); return K
if __name__=='__main__':
    for k in keys()[:int(sys.argv[1])]:
        d,iv,cl,st=run(k); a=d.groupby('node').t.agg(['min','max']); c=d.groupby('node').c.nunique()
        t0=a['min'].min(); print(k,'files',(a['max']-a['min']).tolist(),'node start diff',int(a['min'].diff().iloc[-1]),'pods',c.tolist(),'attack at',round(iv[0]-t0,1) if iv else None,iv and iv[2] in set(d.c),'client',int(cl.t.min()-t0),int(cl.t.max()-t0),len(cl))
