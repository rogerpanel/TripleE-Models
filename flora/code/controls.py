"""Shortcut checks that need no trained model."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import glob,os,numpy as np,hashlib,warnings; warnings.filterwarnings('ignore')
from collections import defaultdict
from sklearn.metrics import roc_auc_score
R=HOME; lag={}
for f in ('lag0.txt','lag1.txt'):
    for l in open(R+f): k,v,*_=l.split(); lag[k]=int(v.split(':')[1])
NL=[];H=defaultdict(list);rate=[];P=[];N=[];ex=0;tot=0;tn=set()
for f in sorted(glob.glob(R+'win/*.npz')):
    k=os.path.basename(f)[:-4]; z=np.load(f); X=z['X'];V=z['V'].tolist();n=X.shape[1]; H[hashlib.md5(X.sum(0).tobytes()).hexdigest()].append(k)
    a,b=(np.log1p(X[z['node']==j][:,:,V.index('writev')].sum(0).astype(float)) for j in (1,2)); L=range(-90,91)
    r=[np.corrcoef(a[max(0,l):n+min(0,l)],b[max(0,-l):n-max(0,l)])[0,1] for l in L]; NL.append((L[int(np.argmax(r))],max(r)))
    if not len(z['iv']): continue
    s=int(z['iv'][0]-z['t0']); tn.add(int(z['node'][z['target']]))
    if k in lag:
        c=np.roll(z['C'][:,0],lag[k]); w=np.array([c[i:i+5].sum() for i in range(0,n-5,5)]); m,sd=w[2:60].mean(),w[2:60].std(); q=np.abs(w-m)/sd; j=s//5; P+=q[j:j+2].tolist(); N+=q[60:j-12].tolist(); rate.append(c[s-60:s].mean()/c[s:s+60].mean())
NL=np.array(NL);print('node1 v node2 lag: median',np.median(NL[:,0]),'range',NL[:,0].min(),NL[:,0].max(),'corr min/median',NL[:,1].min().round(2),np.median(NL[:,1]).round(2))
print('duplicate runs',[v for v in H.values() if len(v)>1]); print('attacked pod on node',tn)
print('load probe AUROC',round(roc_auc_score(np.r_[np.ones(len(P)),np.zeros(len(N))],P+N),3),'request rate before/after attack',np.median(rate).round(3))
