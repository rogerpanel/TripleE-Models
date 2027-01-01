"""LID-DS recordings -> small files: calls per second for each process, the authors' attack times, network times. No detection scores.
usage: python lidds_convert.py FOLDER_WITH_SCENARIO_ZIPS OUT_FOLDER"""
import sys,os,io,re,json,zipfile,gzip,struct,collections,glob
from multiprocessing import Pool
DIR={'<','>'}
def layout(lines):                                   # position of the direction mark and of the call name, by majority
    c=collections.Counter()
    for l in lines:
        p=l.split()
        for i,x in enumerate(p[:12]):
            if x in DIR: c[i]+=1; break
    return c.most_common(1)[0][0] if c else None
def sc(raw):
    head=[]; it=io.TextIOWrapper(raw,encoding='utf-8',errors='replace')
    for l in it:
        head.append(l)
        if len(head)==200: break
    d=layout(head); N=collections.Counter(); E=collections.Counter(); X=[]; t0=t1=None; n=bad=0
    def lines():
        yield from head
        yield from it
    for l in lines():
        p=l.split(None,14)
        if d is None or len(p)<=d or p[d] not in DIR: bad+=1; continue
        s=re.sub(r'\D','',p[0].split('.')[0])
        try: t=int(p[0]) if p[0].isdigit() else float(p[0])
        except ValueError: bad+=1; continue
        sec=int(t/10**max(0,len(s)-10)); name=p[3] if d>=6 else (p[2] if d>=4 else '-'); call=p[d+1] if d+1<len(p) and d<5 and not p[d-1].isidentifier() else p[d-1]
        t0=p[0] if t0 is None else t0; t1=p[0]; n+=1
        if p[d]=='>': N[sec,name,call]+=1
        elif ' res=-' in l or ' fd=-' in l: E[sec,name,call]+=1
        if call in('execve','execveat') and len(X)<400: X.append(l.strip()[:300])
    return dict(direction_at=d,first=t0,last=t1,lines=n,skipped=bad,sample=[h.rstrip()[:300] for h in head[:12]],program_starts=X),N,E
def pcap(b):                                         # packet times only, no content
    if len(b)<24: return None
    m=b[:4]; e={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}.get(m)
    if not e: return dict(kind=b[:4].hex())
    i=24; T=collections.Counter(); first=None
    while i+16<=len(b):
        s,u,k,_=struct.unpack(e[0]+'IIII',b[i:i+16]); i+=16+k; first=first or s+u/e[1]; T[s]+=1
    return dict(first=first,packets=sorted(T.items()))
def recording(a):
    z,inner,out=a; o=os.path.join(out,re.sub(r'[^\w.-]+','_',inner)+'.json.gz')
    if os.path.exists(o): return 'kept'
    try:
        with zipfile.ZipFile(z) as Z: r=zipfile.ZipFile(io.BytesIO(Z.read(inner)))
        R=dict(path=inner,files=[(i.filename,i.file_size) for i in r.infolist()])
        for i in r.infolist():
            f=i.filename.lower()
            if f.endswith('.sc') or f.endswith('.scap.txt'):
                m,N,E=sc(r.open(i)); R['sc']=m; R['counts']=[[*k,N[k],E[k]] for k in sorted(set(N)|set(E))]
            elif f.endswith('.json') and i.file_size<5e6: R['meta']=json.loads(r.read(i))
            elif f.endswith('.pcap'): R['net']=pcap(r.read(i)) if i.file_size<3e8 else 'large'
            elif f.endswith('.res') and i.file_size<5e6: R['res']=r.read(i).decode(errors='replace')
        with gzip.open(o+'.part','wt') as g: json.dump(R,g)
        os.replace(o+'.part',o); return 'ok'
    except Exception as e: return f'ERROR {inner}: {type(e).__name__} {e}'
if __name__=='__main__':
    src,out=sys.argv[1:3]
    for z in sorted(glob.glob(src+'/*.zip'),key=os.path.getsize):
        o=os.path.join(out,os.path.basename(z)[:-4]); os.makedirs(o,exist_ok=True)
        with zipfile.ZipFile(z) as Z: J=[(z,n,o) for n in Z.namelist() if n.endswith('.zip')]
        if not J: print('No recordings recognised. First names:',zipfile.ZipFile(z).namelist()[:15])
        print(os.path.basename(z),len(J),'recordings',flush=True); C=collections.Counter()
        with Pool() as p:
            for k,r in enumerate(p.imap_unordered(recording,J),1):
                C[r[:5]]+=1
                if r[:5]=='ERROR' and C['ERROR']<=5: print(r)
                if k%100==0: print('  ',k,dict(C),flush=True)
        print('  finished',dict(C),flush=True)
