import {createRoot} from 'react-dom/client'
import {useEffect,useRef} from 'react'
import {BrowserRouter,Routes,Route,NavLink,Link,useLocation,Navigate,useNavigate} from 'react-router-dom'
import {Queue} from './Queue'
import {Room} from './Room'
import {Catalog,RunView,Activity} from './Runs'
import {room} from './api'
import './style.css'
const nav=[['/','Investigations'],['/activity','Review activity'],['/repositories','Repositories']]
function Shell(){
  const dialog=useRef<HTMLDialogElement>(null)
  const location=useLocation(),navigate=useNavigate()
  useEffect(()=>{function shortcut(e:KeyboardEvent){if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();dialog.current?.showModal()}}window.addEventListener('keydown',shortcut);return()=>window.removeEventListener('keydown',shortcut)},[])
  useEffect(()=>{document.title=(document.querySelector('h1')?.textContent||'Investigations')+' · Engineering workspace'},[location])
  const params=new URLSearchParams(location.search)
  if(location.pathname==='/'&&params.get('run'))return <Navigate replace to={params.get('case')?room(params.get('run')!,params.get('case')!):'/runs/'+encodeURIComponent(params.get('run')!)}/>
  return <div className="shell"><a className="skip" href="#content">Skip to content</a><aside><div className="brand"><b>▧</b> Engineering workspace</div><small>WORKSPACE</small><nav>{nav.map(([to,text])=><NavLink key={to} end to={to}>{text}</NavLink>)}</nav><a className="legacy" href="/workspace/classic">Classic workspace ↗</a></aside><main id="content"><div className="bar"><Link to="/">Workspace</Link><button onClick={()=>dialog.current?.showModal()}>Go to… <kbd>Ctrl K</kbd></button></div><div className="body"><Routes><Route path="/" element={<Queue/>}/><Route path="/repositories" element={<Catalog/>}/><Route path="/activity" element={<Activity/>}/><Route path="/runs/:run" element={<RunView/>}/><Route path="/runs/:run/cases/:id" element={<Room/>}/><Route path="*" element={<p>Page unavailable. <Link to="/">Open inbox</Link></p>}/></Routes></div></main><dialog ref={dialog}><h2>Go to workspace page</h2>{nav.map(([to,name])=><button key={to} onClick={()=>{dialog.current?.close();navigate(to)}}>{name}</button>)}<button onClick={()=>dialog.current?.close()}>Close</button></dialog></div>
}
createRoot(document.getElementById('root')!).render(<BrowserRouter basename="/workspace/app"><Shell/></BrowserRouter>)
