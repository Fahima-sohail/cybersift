"""Client-side replay of real, scored demo flows for exhibition use."""

import json
import re

import numpy as np
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from cybersift.config import (
    BENIGN_LABEL,
    LABEL_COL,
    LIVE_DEFENCE_ATTACK_LABELS,
    LIVE_DEFENCE_FLOW_COUNT,
    LIVE_DEFENCE_PHASE_SIZE,
    PORT_SERVICE_NAMES,
    RANDOM_STATE,
)
from cybersift.explain import explain_flow
from cybersift.predict import score_flows
from cybersift.ui_components import section_header


_HTML_TEMPLATE = r"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
*{box-sizing:border-box} html,body{margin:0;background:#0A0612;color:#EEE9FF;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}
.shell{min-height:580px;width:100%;border:1px solid #3B2468;border-radius:14px;overflow:hidden;background:#0A0612;position:relative}
.hud{height:92px;padding:10px 14px;background:#140B26;border-bottom:1px solid #3B2468;display:grid;grid-template-columns:1.2fr 3fr 1fr;gap:12px;align-items:center;font:12px/1.35 ui-monospace,SFMono-Regular,Consolas,monospace}
.phase{font-size:18px;font-weight:700;color:#A78BFA}.caption{font:12px/1.35 system-ui,sans-serif;color:#A396C9;margin-top:4px}
.counters{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:7px}.counter{color:#A396C9}.counter b{display:block;color:#EEE9FF;font-size:15px;margin-top:3px}
.meter-label{display:flex;justify-content:space-between;color:#A396C9;margin-bottom:5px}.meter{height:8px;border-radius:8px;background:#0A0612;overflow:hidden}.meter-fill{height:100%;width:0;background:#8B5CF6;border-radius:8px;transition:width .15s linear}
.controls{height:42px;padding:5px 12px;display:flex;align-items:center;gap:8px;background:#140B26;border-bottom:1px solid #3B2468}
button,select{font:12px ui-monospace,SFMono-Regular,Consolas,monospace;color:#EEE9FF;background:#1B1033;border:1px solid #5D3C91;border-radius:7px;padding:7px 10px}button{cursor:pointer}button:hover{border-color:#A78BFA}label{font:12px ui-monospace,SFMono-Regular,Consolas,monospace;color:#A396C9;display:flex;align-items:center;gap:5px}
.threshold{margin-left:auto;color:#A78BFA;font:11px ui-monospace,SFMono-Regular,Consolas,monospace}
.progress-row{height:28px;padding:5px 14px;display:flex;align-items:center;gap:12px;color:#A396C9;font:11px ui-monospace,SFMono-Regular,Consolas,monospace;background:#0A0612}
.progress-track{height:7px;flex:1;border-radius:8px;background:#1B1033;overflow:hidden}.progress-fill{height:100%;width:0;background:linear-gradient(90deg,#8B5CF6,#A78BFA);transition:width .15s linear}
.legend{min-height:32px;padding:5px 12px;display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:5px 14px;color:#A396C9;font:10px ui-monospace,SFMono-Regular,Consolas,monospace;border-bottom:1px solid #3B2468}
.legend-key{display:inline-flex;align-items:center;gap:5px;white-space:nowrap}.legend-dot{width:9px;height:9px;border-radius:50%;display:inline-block}.legend-allowed{background:#A78BFA}.legend-flagged{background:#FF3B5C}.legend-missed{border:1px solid #FF3B5C}.legend-false{border:1px solid #EEE9FF}
.stage{height:352px;position:relative}canvas{display:block;width:100%;height:100%}.tip{display:none;position:absolute;z-index:2;max-width:260px;padding:8px 10px;border:1px solid #A78BFA;border-radius:8px;background:#140B26;color:#EEE9FF;font:12px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;pointer-events:none;box-shadow:0 4px 20px #0009}
.foot{height:34px;padding:8px 12px;text-align:center;color:#A396C9;font-size:11px;line-height:1.3;border-top:1px solid #3B2468}
@media(max-width:800px){.hud{grid-template-columns:1fr 2fr;height:112px}.meterbox{display:none}.stage{height:332px}.counter{font-size:10px}.counter b{font-size:13px}.legend{justify-content:flex-start}}
</style></head><body>
<div class="shell">
  <div class="hud">
    <div><div id="phase" class="phase">NORMAL TRAFFIC</div><div id="caption" class="caption">Ordinary connections pass through.</div></div>
    <div class="counters">
      <div class="counter">ALLOWED<b id="allowed">0</b></div>
      <div class="counter">QUARANTINED<b id="quarantined">0</b></div>
      <div class="counter">ATTACKS CAUGHT<b id="caught">0</b></div>
      <div class="counter">ATTACKS MISSED<b id="missed">0</b></div>
      <div class="counter">FALSE ALARMS<b id="falseAlarms">0</b></div>
    </div>
    <div class="meterbox"><div class="meter-label"><span>THREAT METER</span><span id="meterValue">0%</span></div><div class="meter"><div id="meter" class="meter-fill"></div></div></div>
  </div>
  <div class="progress-row"><span id="progressLabel">Flows processed 0 / 600</span><div class="progress-track"><div id="progressFill" class="progress-fill"></div></div></div>
  <div class="legend"><span>1 dot = 1 network connection</span><span class="legend-key"><i class="legend-dot legend-allowed"></i>purple = allowed</span><span class="legend-key"><i class="legend-dot legend-flagged"></i>red = flagged</span><span class="legend-key"><i class="legend-dot legend-missed"></i>red outline = attack missed</span><span class="legend-key"><i class="legend-dot legend-false"></i>white outline = false alarm</span></div>
  <div class="controls">
    <button id="start">Replay</button><button id="pause">Pause</button>
    <label>Speed <select id="speed"><option>Slow</option><option selected>Normal</option><option>Fast</option></select></label>
    <span class="threshold">ALERT ≥ __THRESHOLD__</span><label><input id="kiosk" type="checkbox"> Kiosk mode</label>
  </div>
  <div class="stage"><canvas id="scene"></canvas><div id="tip" class="tip"></div></div>
  <div class="foot">Each dot is a real network connection from data the model never trained on. Purple = allowed, red = flagged by the Random Forest. This is a replay of recorded traffic, not a live network capture.</div>
</div>
<script>
const flows=__FLOW_DATA__;
const captions=["Normal traffic: ordinary browsing connections pass through.","Flood attack: many requests try to overwhelm a server.","Normal traffic returns between attack periods.","Port scan: probes test which services respond."];
const names=["NORMAL TRAFFIC","FLOOD ATTACK","NORMAL TRAFFIC","PORT SCAN"];
const debugEnabled=__DEBUG__;
const canvas=document.getElementById("scene"),ctx=canvas.getContext("2d");
const phaseEl=document.getElementById("phase"),captionEl=document.getElementById("caption"),tip=document.getElementById("tip");
const allowedEl=document.getElementById("allowed"),quarantineEl=document.getElementById("quarantined"),caughtEl=document.getElementById("caught"),missedEl=document.getElementById("missed"),falseEl=document.getElementById("falseAlarms"),meterEl=document.getElementById("meter"),meterValue=document.getElementById("meterValue");
const progressLabel=document.getElementById("progressLabel"),progressFill=document.getElementById("progressFill");
const reduced=window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const MAX=150,pool=new Array(MAX),active=new Int16Array(MAX),free=new Int16Array(MAX),recent=new Uint8Array(40);
for(let i=0;i<MAX;i++){pool[i]={used:false,flow:0,x:0,y:0,lane:0,state:0,ring:0};free[i]=MAX-1-i;}
let freeCount=MAX,activeCount=0,spawnIndex=0,phaseIndex=0,last=0,paused=false,finished=false,loopAt=0,started=false,wasVisible=false;
let allowed=0,quarantined=0,caught=0,missed=0,falseAlarms=0,processed=0,ringHead=0,ringCount=0,ringTotal=0,lastHud=0;
let width=1,height=1,dpr=1,shieldX=1,allowedX=1,quarantineX=1,spawnCarry=0,fps=0,fpsFrames=0,fpsWindow=0,runStarted=0;
const debugStats={fps:0,dots:0,phase:0,processed:0,spawned:0,complete:false,elapsed:0,maxFloodDots:0};
if(debugEnabled)window.__liveDefenceStats=debugStats;
function resize(){const r=canvas.getBoundingClientRect();dpr=Math.min(window.devicePixelRatio||1,2);width=Math.max(1,r.width);height=Math.max(1,r.height);canvas.width=Math.round(width*dpr);canvas.height=Math.round(height*dpr);ctx.setTransform(dpr,0,0,dpr,0,0);shieldX=width*.52;allowedX=width-62;quarantineX=width-62;}
window.addEventListener("resize",resize);resize();
function speedFactor(){const s=document.getElementById("speed").value;return s==="Slow" ? 0.5 : s==="Fast" ? 2 : 1;}
function updateHud(now){if(now-lastHud<120)return;lastHud=now;allowedEl.textContent=allowed;quarantineEl.textContent=quarantined;caughtEl.textContent=caught;missedEl.textContent=missed;falseEl.textContent=falseAlarms;progressLabel.textContent="Flows processed "+processed+" / "+flows.length;progressFill.style.width=(100*processed/flows.length)+"%";const pct=ringCount?Math.round(100*ringTotal/ringCount):0;meterEl.style.width=pct+"%";meterEl.style.background=pct>50?"#FF3B5C":"#8B5CF6";meterValue.textContent=pct+"%";}
function setPhase(p){phaseIndex=p;phaseEl.textContent=names[p];captionEl.textContent=captions[p];}
function reset(){for(let i=0;i<MAX;i++){pool[i].used=false;free[i]=MAX-1-i;}freeCount=MAX;activeCount=0;spawnIndex=0;processed=0;last=performance.now();runStarted=last;paused=false;finished=false;loopAt=0;allowed=0;quarantined=0;caught=0;missed=0;falseAlarms=0;ringHead=0;ringCount=0;ringTotal=0;spawnCarry=0;recent.fill(0);debugStats.maxFloodDots=0;document.getElementById("pause").textContent="Pause";document.getElementById("start").textContent="Replay";setPhase(0);updateHud(0);}
function spawn(){
 if(spawnIndex>=flows.length)return;
 let idx;
 if(freeCount===0){
  // Reuse the oldest dot that has already reached the shield.
  let oldestPos=-1,oldestId=Infinity;
  for(let pos=0;pos<activeCount;pos++){const candidate=pool[active[pos]];if(candidate.state!==0&&candidate.flow.id<oldestId){oldestPos=pos;oldestId=candidate.flow.id;}}
  if(oldestPos<0)oldestPos=0;
  releaseAt(oldestPos,active[oldestPos]);
  idx=free[--freeCount];
 }else idx=free[--freeCount];
 const o=pool[idx],f=flows[spawnIndex++];
 o.used=true;o.flow=f;o.x=2;o.lane=(spawnIndex%4);o.y=128+o.lane*34;o.state=0;o.ring=0;active[activeCount++]=idx;
}
function registerArrival(f){const v=f.flagged?1:0;if(ringCount===recent.length)ringTotal-=recent[ringHead];else ringCount++;recent[ringHead]=v;ringTotal+=v;ringHead=(ringHead+1)%recent.length;}
function drawShield(){ctx.save();ctx.shadowColor="#A78BFA";ctx.shadowBlur=18;ctx.strokeStyle="#A78BFA";ctx.lineWidth=3;ctx.beginPath();ctx.moveTo(shieldX,120);ctx.lineTo(shieldX+28,130);ctx.lineTo(shieldX+28,165);ctx.quadraticCurveTo(shieldX+28,192,shieldX,207);ctx.quadraticCurveTo(shieldX-28,192,shieldX-28,165);ctx.lineTo(shieldX-28,130);ctx.closePath();ctx.stroke();ctx.shadowBlur=0;ctx.fillStyle="#EEE9FF";ctx.font="bold 12px system-ui";ctx.textAlign="center";ctx.fillText("CYBERSIFT",shieldX,224);ctx.strokeStyle="rgba(167,139,250,.65)";ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(shieldX-40,120+(performance.now()%1700)/10);ctx.lineTo(shieldX+40,120+(performance.now()%1700)/10);ctx.stroke();ctx.restore();}
function drawBox(x,y,w,h,label,color){ctx.strokeStyle=color;ctx.lineWidth=1.5;ctx.strokeRect(x,y,w,h);ctx.fillStyle="#A396C9";ctx.font="11px ui-monospace,monospace";ctx.textAlign="center";ctx.fillText(label,x+w/2,y+h/2+4);}
function releaseAt(pos,idx){const lastIdx=active[--activeCount];active[pos]=lastIdx;const o=pool[idx];o.used=false;free[freeCount++]=idx;}
function frame(now){
 requestAnimationFrame(frame);
 const frameElement=window.frameElement,visible=!frameElement||frameElement.getClientRects().length>0;
 if(!visible){wasVisible=false;last=now;return;}
 if(!wasVisible){last=now;wasVisible=true;}
 if(now-last>500)last=now;
 if(!started){started=true;reset();last=now;}
 if(paused){last=now;return;}const dt=Math.max(0,(now-last)/1000);last=now;
 if(finished){if(document.getElementById("kiosk").checked&&now>=loopAt)reset();else{paint(now);return;}}
 // Accumulate elapsed seconds, then spawn every flow that is due.
 spawnCarry+=dt*speedFactor();
 while(spawnIndex<flows.length){
  const phase=flows[spawnIndex].phase;
  if(phase!==phaseIndex)setPhase(phase);
  const interval=1/(phase===1||phase===3?25:8);
  if(spawnCarry<interval)break;
  spawn();spawnCarry-=interval;
 }
 for(let pos=activeCount-1;pos>=0;pos--){const idx=active[pos],o=pool[idx],f=o.flow;if(o.state===0){o.x+=(shieldX-40)/2.5*dt*speedFactor();if(o.x>=shieldX-32){processed++;registerArrival(f);if(f.flagged){o.state=1;o.ring=0;if(f.true_label==="attack")caught++;else falseAlarms++;quarantined++;}else{o.state=2;allowed++;if(f.true_label==="attack")missed++;}}}else if(o.state===1){o.ring+=dt;if(o.ring>.45){o.state=3;}}else if(o.state===2){const step=Math.min(1,dt*2.4*speedFactor());o.x+=(allowedX-o.x)*step;o.y+=(44-o.y)*step;if(Math.abs(o.x-allowedX)<4&&Math.abs(o.y-44)<4){o.state=4;o.ring=0;}}else if(o.state===3){const step=Math.min(1,dt*2.4*speedFactor());o.x+=(quarantineX-o.x)*step;o.y+=(height-34-o.y)*step;if(Math.abs(o.x-quarantineX)<4&&Math.abs(o.y-(height-34))<4){releaseAt(pos,idx);continue;}}else if(o.state===4){o.ring+=dt;if(o.ring>.45){releaseAt(pos,idx);continue;}}}
 if(spawnIndex>=flows.length&&activeCount===0){finished=true;loopAt=now+2000;phaseEl.textContent="SCENARIO COMPLETE";captionEl.textContent="All "+processed+" recorded connections have reached the shield.";document.getElementById("pause").textContent="Replay";}
 paint(now);updateHud(now);}
function paint(now){ctx.clearRect(0,0,width,height);ctx.fillStyle="#0A0612";ctx.fillRect(0,0,width,height);ctx.strokeStyle="rgba(167,139,250,.07)";ctx.lineWidth=1;for(let x=0;x<width;x+=32){ctx.beginPath();ctx.moveTo(x,0);ctx.lineTo(x,height);ctx.stroke();}for(let y=0;y<height;y+=32){ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(width,y);ctx.stroke();}
 ctx.fillStyle="#A396C9";ctx.font="11px ui-monospace,monospace";ctx.textAlign="left";ctx.fillText("INCOMING TRAFFIC",12,20);drawBox(width-112,26,100,36,"ALLOWED","#8B5CF6");drawBox(width-112,height-54,100,40,"QUARANTINE","#FF3B5C");drawShield();
 for(let pos=0;pos<activeCount;pos++){const o=pool[active[pos]],f=o.flow;const caughtState=o.state===1||o.state===3;const color=caughtState||f.flagged?"#FF3B5C":"#A78BFA";ctx.beginPath();ctx.arc(o.x,o.y,4.5,0,Math.PI*2);ctx.fillStyle=color;ctx.shadowColor=color;ctx.shadowBlur=7;ctx.globalAlpha=o.state===4?Math.max(0,1-o.ring/.45):1;ctx.fill();ctx.globalAlpha=1;ctx.shadowBlur=0;if((f.true_label==="attack"&&!f.flagged)||(f.true_label==="normal"&&f.flagged)){ctx.beginPath();ctx.arc(o.x,o.y,7,0,Math.PI*2);ctx.strokeStyle=f.true_label==="attack"?"#FF3B5C":"#EEE9FF";ctx.lineWidth=1;ctx.stroke();}if(o.state===1&&!reduced){ctx.beginPath();ctx.arc(shieldX,o.y,10+o.ring*22,0,Math.PI*2);ctx.strokeStyle="rgba(255,59,92,"+Math.max(0,.8-o.ring*1.5)+")";ctx.lineWidth=2;ctx.stroke();}}
 if(debugEnabled){fpsFrames++;if(now-fpsWindow>=500){fps=Math.round(fpsFrames*1000/(now-fpsWindow||1));fpsFrames=0;fpsWindow=now;}ctx.fillStyle="#EEE9FF";ctx.font="10px ui-monospace,monospace";ctx.textAlign="left";ctx.fillText("FPS "+fps+" · DOTS "+activeCount,10,height-10);debugStats.fps=fps;debugStats.dots=activeCount;debugStats.phase=phaseIndex;debugStats.processed=processed;debugStats.spawned=spawnIndex;debugStats.complete=finished;debugStats.elapsed=(now-runStarted)/1000;if(phaseIndex===1&&activeCount>debugStats.maxFloodDots)debugStats.maxFloodDots=activeCount;}
 }
function tooltipAt(x,y){let best=-1,dist=12;for(let pos=0;pos<activeCount;pos++){const o=pool[active[pos]],dx=o.x-x,dy=o.y-y,d=dx*dx+dy*dy;if(d<dist*dist){dist=Math.sqrt(d);best=pos;}}if(best<0){tip.style.display="none";return;}const f=pool[active[best]].flow;tip.textContent="flow #"+f.id+" · "+f.service+" · risk "+f.risk.toFixed(3)+" · "+f.reason;tip.style.display="block";tip.style.left=Math.min(x+12,width-270)+"px";tip.style.top=Math.max(4,y-48)+"px";}
canvas.addEventListener("pointermove",e=>{const r=canvas.getBoundingClientRect();tooltipAt(e.clientX-r.left,e.clientY-r.top);});canvas.addEventListener("pointerleave",()=>{tip.style.display="none";});canvas.addEventListener("pointerdown",e=>{const r=canvas.getBoundingClientRect();tooltipAt(e.clientX-r.left,e.clientY-r.top);});
document.getElementById("start").addEventListener("click",()=>reset());document.getElementById("pause").addEventListener("click",e=>{if(finished){reset();return;}paused=!paused;e.currentTarget.textContent=paused?"Play":"Pause";});
requestAnimationFrame(frame);
</script></body></html>"""


def _service_port(port):
    """Return a displayable service and port for a real flow row."""
    number = pd.to_numeric(pd.Series([port]), errors="coerce").iloc[0]
    if pd.isna(number) or not np.isfinite(number):
        return "Port unknown"
    number = int(number)
    return f"{PORT_SERVICE_NAMES.get(number, f'Port {number}')} / {number}"


def build_stream(sample_df, artifact, threshold):
    """Build 600 reproducible labeled flows and score them at the current threshold."""
    if LABEL_COL not in sample_df:
        raise ValueError(f"The demo sample must include '{LABEL_COL}'.")
    labels = sample_df[LABEL_COL].astype("string").str.strip()
    benign = sample_df.loc[labels.eq(BENIGN_LABEL)]
    specs = [
        (0, 0, 150),
        (1, 1, 53),
        (1, 2, 52),
        (1, 0, 45),
        (2, 0, 150),
        (3, 3, 105),
        (3, 0, 45),
    ]
    attack_names = LIVE_DEFENCE_ATTACK_LABELS
    pieces = []
    for phase, label_index, count in specs:
        label = BENIGN_LABEL if label_index == 0 else attack_names[label_index - 1]
        choices = benign if label_index == 0 else sample_df.loc[labels.eq(label)]
        if len(choices) < count:
            raise ValueError(f"The demo sample needs {count} rows for '{label}'.")
        rows = choices.sample(n=count, random_state=RANDOM_STATE + phase * 17 + label_index * 3)
        rows = rows.copy()
        rows["_phase"] = phase
        pieces.append(rows)

    stream = pd.concat(pieces, ignore_index=True)
    phases = []
    for phase in range(4):
        rows = stream.loc[stream["_phase"].eq(phase)].sample(
            frac=1,
            random_state=RANDOM_STATE + phase,
        )
        phases.append(rows)
    stream = pd.concat(phases, ignore_index=True).drop(columns="_phase")
    if len(stream) != LIVE_DEFENCE_FLOW_COUNT:
        raise ValueError(f"Expected {LIVE_DEFENCE_FLOW_COUNT} flows in the replay.")
    scored, _ = score_flows(stream, artifact, threshold=threshold)

    output = []
    for index, (_, row) in enumerate(scored.iterrows(), start=1):
        explanations = explain_flow(row, artifact, top_k=1)
        reason = explanations[0]["explanation"] if explanations else "No standout feature difference."
        reason = re.sub(r"\s+", " ", reason).strip()
        label = str(row[LABEL_COL]).strip()
        output.append(
            {
                "id": index,
                "risk": float(row["risk_score"]),
                "flagged": bool(row["flagged"]),
                "true_label": "normal" if label == BENIGN_LABEL else "attack",
                "service": _service_port(row.get("Destination Port")),
                "reason": reason[:150],
                "phase": (index - 1) // LIVE_DEFENCE_PHASE_SIZE,
            }
        )
    return output


def build_html(flows, threshold):
    """Return self-contained canvas animation HTML with scored flow JSON."""
    safe_json = json.dumps(flows, separators=(",", ":"), allow_nan=False)
    debug_enabled = st.query_params.get("debug", "0") == "1"
    return (
        _HTML_TEMPLATE.replace("__FLOW_DATA__", safe_json)
        .replace("__THRESHOLD__", f"{float(threshold):.3f}")
        .replace("__DEBUG__", json.dumps(debug_enabled))
    )


def render_live_defence(artifact, threshold, demo_loader):
    """Render the client-side replay tab with real model-scored sample flows."""
    section_header(
        "Live Defence",
        "Watch recorded connections reach the model, then see which ones are flagged.",
        help_text="Each flow is a real labeled row from the held-out demo sample; no network traffic is generated.",
    )
    try:
        current_threshold = float(threshold)
        previous_threshold = st.session_state.get("live_defence_threshold")
        saved_html = st.session_state.get("live_defence_html")
        if saved_html is None or previous_threshold != current_threshold:
            with st.spinner("Scoring 600 recorded flows…"):
                flows = build_stream(demo_loader(), artifact, current_threshold)
                saved_html = build_html(flows, current_threshold)
            st.session_state["live_defence_threshold"] = current_threshold
            st.session_state["live_defence_html"] = saved_html
        components.html(saved_html, height=600, scrolling=False)
    except Exception as error:
        st.error(f"Live Defence could not prepare the demo stream: {error}")
