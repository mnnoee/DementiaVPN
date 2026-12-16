#!/usr/bin/env python3
import importlib.util, json, socket, struct
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT=Path("/root/lab"); EXP=ROOT/"ml_evasion"; OUT=ROOT/"openworld_exp"/"eval"; OUT.mkdir(parents=True,exist_ok=True)
TARGET={"10.30.2.20","10.30.2.21","10.30.2.22","10.30.2.23"}

def read_pcap_packets(path):
    with open(path,"rb") as f:
        gh=f.read(24)
        if len(gh)<24: return
        magic=struct.unpack("<I",gh[:4])[0]
        endian="<" if magic in (0xA1B2C3D4,0xA1B23C4D) else ">"
        while True:
            rh=f.read(16)
            if len(rh)<16: break
            ts_sec,ts_usec,incl,_=struct.unpack(endian+"IIII",rh)
            frame=f.read(incl)
            if len(frame)<incl: break
            yield ts_sec+ts_usec/1e6, frame

def ipv4_parse(frame):
    if len(frame)<14: return None
    et=struct.unpack("!H",frame[12:14])[0]; off=14
    if et==0x8100:
        if len(frame)<18: return None
        et=struct.unpack("!H",frame[16:18])[0]; off=18
    if et!=0x0800 or len(frame)<off+20: return None
    ihl=(frame[off]&0x0F)*4
    if ihl<20 or len(frame)<off+ihl: return None
    total_len=struct.unpack("!H",frame[off+2:off+4])[0]; proto=frame[off+9]
    src=socket.inet_ntoa(frame[off+12:off+16]); dst=socket.inet_ntoa(frame[off+16:off+20])
    if proto not in (6,17) or len(frame)<off+ihl+4: return None
    sport,dport=struct.unpack("!HH",frame[off+ihl:off+ihl+4])
    return proto,src,dst,sport,dport,total_len or len(frame)-off

def flowpic_diverse(path):
    flows={}
    for ts,frame in read_pcap_packets(path):
        d=ipv4_parse(frame)
        if not d: continue
        proto,src,dst,sport,dport,plen=d
        if src not in TARGET and dst not in TARGET: continue
        a=(src,sport); b=(dst,dport)
        key=(src,dst,sport,dport,proto) if a<=b else (dst,src,dport,sport,proto)
        flows.setdefault(key,[]).append((ts,plen))
    out={6:[],17:[]}
    for key,pkts in flows.items():
        if len(pkts)<2: continue
        t0,t1=pkts[0][0],pkts[-1][0]; dur=max(t1-t0,1e-6)
        hist=np.zeros((32,32),dtype=np.float32)
        for ts,plen in pkts:
            x=int(min(31,max(0,(ts-t0)/dur*32))); y=int(min(31,max(0,plen/1500.0*32)))
            hist[y,x]+=1.0
        hist/=max(float(len(pkts)),1.0)
        out[key[4]].append(hist.reshape(-1))
    return {k:np.stack(v) if v else np.zeros((0,1024),np.float32) for k,v in out.items()}

def load_npy(path):
    a=np.load(path)
    return a.astype(np.float32)

def low_fpr(y, prob, budgets):
    y=np.asarray(y,int); prob=np.asarray(prob,float)
    nb=int((y==0).sum()); nt=int((y==1).sum())
    order=np.argsort(-prob,kind="mergesort"); ys=y[order]
    best={b:(0,0) for b in budgets}; fp=tp=0; i=0
    while i<len(prob):
        score=prob[order[i]]; j=i
        while j<len(prob) and prob[order[j]]==score:
            if ys[j]==0: fp+=1
            else: tp+=1
            j+=1
        fpr=fp/nb
        for b in budgets:
            if fpr<=b+1e-12 and tp/nt>=best[b][0]:
                best[b]=(tp/nt,fp)
        i=j
    def ppv(tpr,fpr,prev=.01):
        den=tpr*prev+fpr*(1-prev); return tpr*prev/den if den>0 else 0
    return {"n_benign":nb,"n_tunnel":nt,"min_nonzero_fpr":1.0/nb,
            "points":{str(b):{"fp":best[b][1],"fpr":best[b][1]/nb,"tpr":best[b][0],"ppv@1%":ppv(best[b][0],best[b][1]/nb)} for b in budgets}}

def mk(name):
    if name=="flowpic_rf": return RandomForestClassifier(n_estimators=300,class_weight="balanced",random_state=42,n_jobs=-1)
    return Pipeline([("s",StandardScaler()),("c",MLPClassifier(hidden_layer_sizes=(64,),max_iter=300,early_stopping=True,random_state=42))])

def ev(Xb,Xt,model):
    X=np.vstack([Xb,Xt]); y=np.array([0]*len(Xb)+[1]*len(Xt))
    order=np.arange(len(X)); rng=np.random.RandomState(42); rng.shuffle(order)
    # 5-fold OOF for a more stable AUC estimate
    from sklearn.model_selection import StratifiedKFold
    skf=StratifiedKFold(5,shuffle=True,random_state=42); oof=np.zeros(len(y))
    for tr,te in skf.split(X,y):
        m=mk(model); m.fit(X[tr],y[tr]); oof[te]=m.predict_proba(X[te])[:,1]
    # direct fit on all train then evaluate test? X includes both train and test? Here Xb/Xt are TEST benign+tunnel only for AUC; but model must be trained separately.
    raise RuntimeError("unused")

def fit_eval(Xb_tr,Xt_tr,Xb_te,Xt_te,model):
    Xtr=np.vstack([Xb_tr,Xt_tr]); ytr=np.array([0]*len(Xb_tr)+[1]*len(Xt_tr))
    Xte=np.vstack([Xb_te,Xt_te]); yte=np.array([0]*len(Xb_te)+[1]*len(Xt_te))
    m=mk(model); m.fit(Xtr,ytr); prob=m.predict_proba(Xte)[:,1]
    pred=(prob>=.5).astype(int)
    return {"roc_auc":float(roc_auc_score(yte,prob)),"accuracy":float(accuracy_score(yte,pred)),
            "f1":float(f1_score(yte,pred,zero_division=0)),
            "confusion":confusion_matrix(yte,pred,labels=[0,1]).tolist(),
            "low_fpr":low_fpr(yte,prob,[0.0,0.001,0.002,0.005,0.01,0.05]),
            "n_train_benign":len(Xb_tr),"n_train_tunnel":len(Xt_tr),"n_test_benign":len(Xb_te),"n_test_tunnel":len(Xt_te)}

# load existing flowpic
s4b1=load_npy(EXP/"stage4_abba/flowpic/stage4_abba_tcp_benign_s1.npy")
s4b2=load_npy(EXP/"stage4_abba/flowpic/stage4_abba_tcp_benign_s2.npy")
s3b1=load_npy(EXP/"stage3_lanes/flowpic/stage3_lanes_tcp_benign_s1.npy")
s3b2=load_npy(EXP/"stage3_lanes/flowpic/stage3_lanes_tcp_benign_s2.npy")
s4t1=load_npy(EXP/"stage4_abba/flowpic/stage4_abba_tcp_tunnel_s1.npy")
s4t2=load_npy(EXP/"stage4_abba/flowpic/stage4_abba_tcp_tunnel_s2.npy")
s3t1=load_npy(EXP/"stage3_lanes/flowpic/stage3_lanes_tcp_tunnel_s1.npy")
s3t2=load_npy(EXP/"stage3_lanes/flowpic/stage3_lanes_tcp_tunnel_s2.npy")
u1b1=load_npy(EXP/"stage1_frag1200/flowpic/stage1_frag1200_udp_benign_s1.npy")
u1b2=load_npy(EXP/"stage1_frag1200/flowpic/stage1_frag1200_udp_benign_s2.npy")
u1t1=load_npy(EXP/"stage1_frag1200/flowpic/stage1_frag1200_udp_tunnel_s1.npy")
u1t2=load_npy(EXP/"stage1_frag1200/flowpic/stage1_frag1200_udp_tunnel_s2.npy")
# diverse flowpics
div={}
for s in (1,2):
    div[s]=flowpic_diverse(str(ROOT/"openworld_exp"/f"benign_diverse_s{s}.pcap"))
    print("diverse",s,{k:len(v) for k,v in div[s].items()})
# voip flowpic via voip_ml_eval helper
spec=importlib.util.spec_from_file_location("vme","/root/lab/dist/voip_ml_eval.py")
vme=importlib.util.module_from_spec(spec); spec.loader.exec_module(vme)
vp={}
for s in (1,2):
    vb,_=vme.flowpic_features(str(ROOT/"voip_exp"/f"benign2_s{s}.pcap"),"benign",4.5,5.5)
    vt,_=vme.flowpic_features(str(ROOT/"voip_exp"/f"paranoid2_s{s}.pcap"),"tunnel",4.5,5.5)
    vp[s]=(np.stack(vb).astype(np.float32),np.stack(vt).astype(np.float32))
    print("voip fp",s,len(vb),len(vt))
# TCP splits
tcp_tr_b_closed=np.vstack([s4b1,s3b1,s3b2])
tcp_tr_b_open=np.vstack([tcp_tr_b_closed,div[1][6]])
tcp_te_b_open=np.vstack([s4b2,div[2][6]])
tcp_te_b_closed=np.vstack([s4b2,div[1][6],div[2][6]])
# UDP splits
udp_tr_b_closed=np.vstack([u1b1,vp[1][0]])
udp_tr_b_open=np.vstack([udp_tr_b_closed,div[1][17]])
udp_te_b_open=np.vstack([u1b2,vp[2][0],div[2][17]])
udp_te_b_closed=np.vstack([u1b2,vp[2][0],div[1][17],div[2][17]])
print("FP counts TCP",len(tcp_tr_b_closed),len(tcp_tr_b_open),len(tcp_te_b_open),len(tcp_te_b_closed))
print("FP counts UDP",len(udp_tr_b_closed),len(udp_tr_b_open),len(udp_te_b_open),len(udp_te_b_closed))
results={"tcp":{},"udp":{}}
for tname,tr,te in [("tcp_stage4",s4t1,s4t2),("tcp_lanes",s3t1,s3t2)]:
    results["tcp"][tname]={}
    for regime,btr,bte in [("closed",tcp_tr_b_closed,tcp_te_b_closed),("open",tcp_tr_b_open,tcp_te_b_open)]:
        results["tcp"][tname][regime]={}
        for model in ("flowpic_rf","flowpic_mlp"):
            print("FP TCP",tname,regime,model,flush=True)
            r=fit_eval(btr,tr,bte,te,model)
            results["tcp"][tname][regime][model]=r
            print(f"  AUC={r['roc_auc']:.4f} TPR@0.1={r['low_fpr']['points']['0.001']['tpr']:.3f} fp={r['low_fpr']['points']['0.001']['fp']}/{r['n_test_benign']}",flush=True)
for tname,tr,te in [("udp_frag",u1t1,u1t2),("udp_paranoid",vp[1][1],vp[2][1])]:
    results["udp"][tname]={}
    for regime,btr,bte in [("closed",udp_tr_b_closed,udp_te_b_closed),("open",udp_tr_b_open,udp_te_b_open)]:
        results["udp"][tname][regime]={}
        for model in ("flowpic_rf","flowpic_mlp"):
            print("FP UDP",tname,regime,model,flush=True)
            r=fit_eval(btr,tr,bte,te,model)
            results["udp"][tname][regime][model]=r
            print(f"  AUC={r['roc_auc']:.4f} TPR@0.1={r['low_fpr']['points']['0.001']['tpr']:.3f} fp={r['low_fpr']['points']['0.001']['fp']}/{r['n_test_benign']}",flush=True)
json.dump(results,open(OUT/"summary_flowpic.json","w"),indent=2)
print("wrote",OUT/"summary_flowpic.json")
