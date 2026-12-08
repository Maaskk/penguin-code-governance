import {useState,type FormEvent} from 'react'
import {Link,useParams,useSearchParams} from 'react-router-dom'
import {api,enc,useRead,type Workspace,type Investigation} from './api'
function Source({path}:{path:string}){
 const {data,error}=useRead<{text:string;start:number;id:string;blob:string}>(path)
 return data?<><pre>{data.text.split('\n').map((s,i)=>data.start+i+'  '+s).join('\n')}</pre><small>Citation {data.id} · Blob {data.blob}</small></>:<p role="status">{error||'Loading source…'}</p>
}
function Review({item,run,refresh}:{item:Investigation;run:string;refresh:()=>Promise<void>}){
 const [action,setAction]=useState('decision'),[busy,setBusy]=useState(false),[message,setMessage]=useState('')
 const [draftVersion,setVersion]=useState(item.version)
 async function submit(e:FormEvent<HTMLFormElement>){
  e.preventDefault();const form=e.currentTarget
  const fields=Object.fromEntries(new FormData(form))
  const body:Record<string,unknown>={...fields,expected_version:draftVersion}
  if(action==='assignment')body.owner=fields.owner||null
  if(action==='evidence-response')body.request_version=Number(fields.request_version)
  const root='/api/workspace/'+enc(run)+'/'+enc(item.id)
  const path=action==='decision'?'/api/runs/'+enc(run)+'/findings/'+enc(item.id)+'/decision':root+'/'+action
  setBusy(true)
  try{await api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});setVersion(draftVersion+1);form.reset();setMessage('Saved');await refresh()}
  catch(err){setMessage(String(err));await refresh().catch(()=>{})}finally{setBusy(false)}
 }
 return <form onSubmit={submit}><label>Review action<select value={action} onChange={e=>setAction(e.target.value)}>{['decision','assignment','notes','status',...(item.evidence_requests?.some(r=>!r.resolved)?['evidence-response']:[])].map(k=><option key={k}>{k}</option>)}</select></label>
 <div key={action}>{action==='decision'?<><label>Decision<select name="status">{['confirmed','dismissed','deferred'].map(v=><option key={v}>{v}</option>)}</select></label><label>Adjudicated priority<select name="priority" defaultValue={item.decision?.priority||item.proposed_severity||item.priority}>{['error','warning','note'].map(v=><option key={v}>{v}</option>)}</select></label><label>Reason<textarea name="reason" required/></label></>:action==='assignment'?<label>Reviewer account<input name="owner" defaultValue={item.owner||''}/></label>:action==='status'?<label>Lifecycle<select name="status">{['open','investigating','awaiting_evidence','reviewed'].map(v=><option key={v}>{v}</option>)}</select></label>:<>{action==='notes'?<label>Note type<select name="kind"><option>comment</option><option>evidence_request</option></select></label>:<label>Request<select name="request_version">{item.evidence_requests?.filter(r=>!r.resolved).map(r=><option key={r.version} value={r.version}>{r.text}</option>)}</select></label>}<label>Message<textarea name="text" required/></label></>}</div>
 {draftVersion!==item.version?<button type="button" onClick={()=>{setVersion(item.version);setMessage('Draft retained. Review it before saving.')}}>Use current version {item.version}</button>:<button disabled={busy}>Save {action}</button>}<p role="status">{message}</p></form>
}
function Case({run,id}:{run:string;id:string}){
 const path='/api/workspace/'+enc(run)
 const initial=useRead<Workspace>(path),[fresh,setFresh]=useState<Workspace>()
 const [params,update]=useSearchParams()
 const data=fresh||initial.data,item=data?.investigations.find(i=>i.id===id)
 if(!data||!item)return <p role="status">{initial.error||(data?'Investigation unavailable':'Loading investigation…')}</p>
 const index=Number(params.get('observation')||0),obs=item.evidence[index]
 return <><header><small><Link to="/">Investigations</Link> / <Link to={'/runs/'+enc(run)}>{data.repo}</Link> / {data.commit.slice(0,12)}</small><h1>{item.title}</h1></header><div className="panes"><section className="panel"><h2>Observations · {item.evidence.length}</h2>{item.evidence.map((x,i)=><button key={i} className={index===i?'selected':''} aria-pressed={index===i} onClick={()=>update({observation:String(i)})}>{x.tool}<small>{x.rule}</small></button>)}{!item.evidence.length&&<p>{item.description||'No scanner observation published.'}</p>}</section><section className="panel"><h2>Scanner evidence</h2>{obs?<><strong>{obs.file} · L{obs.line}</strong><p>{obs.message}</p><small>Effective severity · {obs.severity}</small><details><summary>Original observation</summary><pre>{JSON.stringify(obs,null,2)}</pre></details><h2>Verified source</h2><Source path={path+'/'+enc(id)+'/source/'+index}/></>:<p>Source unavailable for this selection.</p>}</section><section className="panel"><h2>Review inspector</h2><small>Lifecycle · {item.status} · v{item.version}</small><p>{item.owner||'Unassigned'}</p><small>Suggested severity · {item.priority||item.proposed_severity||'Unknown'}</small><small>Human adjudication · {item.decision?.priority||'Pending'}</small>{data.can_review?<Review item={item} run={run} refresh={async()=>setFresh(await api<Workspace>(path))}/>:<p>Read-only access</p>}</section></div><h2>Review history</h2>{item.history.length?item.history.map(h=><details key={h.version}><summary>v{h.version} · {h.kind} · {String(h.value.reviewer||'Unknown reviewer')}</summary><pre>{JSON.stringify(h.value,null,2)}</pre></details>):<p>No human review recorded.</p>}</>
}
export function Room(){const {run='',id=''}=useParams();return <Case key={run+'/'+id} run={run} id={id}/>}
