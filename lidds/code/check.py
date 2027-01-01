"""Checks 1, 2 and 4 of the plan: attack start, clocks, lengths, dates."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import pickle,numpy as np,datetime
from sklearn.metrics import roc_auc_score
D=pickle.load(__import__('gzip').open(HOME+'all.pkl.gz','rb')); q=lambda v:np.percentile(v,[0,5,50,95,100]).round(2).tolist()
for s in sorted({d['scen'] for d in D}):
    A=[d for d in D if d['scen']==s and d['exploit']]; N=[d for d in D if d['scen']==s and d['part']=='test/normal']; print('##',s)
    st=[d['ex'][0][0]-d['t0'] for d in A]; print('exploit start after first call',q(st),'time names',{(e[1],e[2]) for d in A for e in d['ex']},'exploits per rec',{len(d['ex']) for d in A})
    print('exploit to end',q([d['t0']+d['len']-d['ex'][0][0] for d in A]),'before start',sum(x<0 for x in st),'after end',sum(d['ex'][0][0]>d['t0']+d['len'] for d in A))
    print('AUROC of recording length (shorter=attack)',round(roc_auc_score([1]*len(A)+[0]*len(N),[-d['len'] for d in A+N]),3))
    ov=[x for d in A if d['len']<300 for x in [d]]; print('span>60s',[(round(d['len']),d['rt'],round(st[i])) for i,d in enumerate(A) if d['len']>60][:8],sum(d['len']>60 for d in A),'normal',sum(d['len']>60 for d in N))
    print('first packet - first call',q([d['net0']-d['t0'] for d in A+N if d['net0']]))
    L=[]
    for d in (A+N)[:]:
        x=d['sec']; 
        if len(x)<15 or len(x)>100: continue
        a,b=np.log1p(x[:,0]),np.log1p(x[:,1]); r={}
        for l in range(-6,7): u,v=(a[l:],b[:len(b)-l]) if l>=0 else (a[:l],b[-l:]); r[l]=np.corrcoef(u,v)[0,1] if u.std()>0 and v.std()>0 else -1
        k=max(r,key=r.get); L.append((k,r[k]))
    L=np.array(L); g=L[:,1]>.6; print('call-packet lag s: ',{int(k):int((L[g,0]==k).sum()) for k in np.unique(L[g,0])},'usable',g.sum(),'of',len(L))
    f=lambda v:sorted({datetime.datetime.utcfromtimestamp(d['t0']).strftime('%m-%d') for d in v}); print('dates attack',f(A),'normal',f(N),'train',f([d for d in D if d['scen']==s and d['part']=='training']))
