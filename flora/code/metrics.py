"""usage: metrics.py PREFIX ; tables of detection results from saved scores"""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import warnings; warnings.filterwarnings("ignore")
import glob,os,sys,numpy as np
from collections import defaultdict
from sklearn.metrics import roc_auc_score
R=HOME; W=5; pre=sys.argv[1]
def meta(k):
    z=np.load(f'{R}win/{k}.npz'); T=z['X'].shape[1]//W; s=np.arange(T)*W; y=np.zeros(T,int); y[:2]=-1; iv=None
    if len(z['iv']): a,b=z['iv']-z['t0']; iv=(a,b); y[(s<b+60)&(s+W>a)]=-1; y[(s<b)&(s+W>a)]=1
    return y,iv
MT={os.path.basename(f)[:-4]:meta(os.path.basename(f)[:-4]) for f in glob.glob(R+'win/*.npz')}
def events(s,ok,th):                                              # alarms closer than 60 s are one alarm
    i=np.where(ok&(s>th))[0]; return 0 if not len(i) else 1+int((np.diff(i)*W>60).sum())
def threshold(S):                                                 # lowest threshold with at most one false alarm per hour on training runs
    c=np.unique(np.concatenate([s[MT[k][0]==0] for k,s in S.items()])); h=sum((MT[k][0]==0).sum() for k in S)*W/3600; lo,hi=0,len(c)-1
    while lo<hi:
        m=(lo+hi)//2
        if sum(events(s,MT[k][0]==0,c[m]) for k,s in S.items())/h<=1: hi=m
        else: lo=m+1
    return c[lo]
def wil(k,n,z=1.96): p=k/n;d=1+z*z/n;m=(p+z*z/2/n)/d;w=z*np.sqrt(p*(1-p)/n+z*z/4/n/n)/d; return m-w,m+w
OUT=defaultdict(dict); rng=np.random.default_rng(0)
FL=[np.load(f) for f in sorted(glob.glob(f'{R}scores/{pre}.*.npz'))]; print(pre,len(FL),'folds')
for z in FL:
    I=defaultdict(dict)
    for q in z.files:
        if '|' in q: p,k,v,a=q.split('|'); I[p,v,a][k]=z[q]
    if pre[:1]: th={a:threshold(S) for (p,v,a),S in I.items() if p=='tr'}
    for (p,v,a),S in I.items():
        if p!='te': continue
        D=OUT[v,a]
        for k,s in S.items():
            y,iv=MT[k]; r=dict(h=(y==0).sum()*W/3600,fa=events(s,y==0,th[a]),s=s,y=y,th=th[a])
            if iv: i=np.where((y==1)&(s>th[a]))[0]; r['hit']=len(i)>0; r['delay']=(i[0]+1)*W-iv[0] if len(i) else np.nan; c=np.where((y==0)&(np.arange(len(y))*W<iv[0]-60))[0]; n=(y==1).sum(); j=rng.integers(c[0],c[-1]-n); r['null']=(s[j:j+n]>th[a]).any(); r['nw']=(j,n)
            D[k+('' if iv else str(len(D)))]=r
def auc(D,null=False):
    p=np.concatenate([r['s'][r['nw'][0]:sum(r['nw'])] if null else r['s'][r['y']==1] for r in D if 'hit' in r]); q=np.concatenate([r['s'][r['y']==0] for r in D]); return roc_auc_score(np.r_[np.ones(len(p)),np.zeros(len(q))],np.r_[p,q])
if __name__=='__main__':
    print(f"{'variant':12}{'detector':11}{'found':>9} {'95% CI':>13}{'FA/h':>7}{'delay':>7}{'AUROC':>7}{'null':>7}{'nullhit':>8}")
    for (v,a),D in sorted(OUT.items(),key=lambda x:(x[0][0]!='clean',x[0])):
        D=list(D.values()); A=[r for r in D if 'hit' in r]; k=sum(r['hit'] for r in A); l,h=wil(k,len(A)); print(f"{v:12}{a:11}{k:4}/{len(A):<4} {l:6.2f}-{h:.2f}{sum(r['fa'] for r in D)/sum(r['h'] for r in D):7.2f}{np.nanmedian([r['delay'] for r in A]):7.1f}{auc(D):7.3f}{auc(D,True):7.3f}{sum(r['null'] for r in A):6}")
    for z in [z for z in FL[:2] if 'imp' in z.files]: print(z['imp'].tolist(),int(z['npos']))
