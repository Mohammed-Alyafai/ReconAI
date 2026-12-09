import { WebGPURenderer, Scene, PerspectiveCamera, Group, BufferGeometry, Float32BufferAttribute, LineSegments, LineBasicMaterial, InstancedMesh, SphereGeometry, MeshBasicMaterial, Object3D, Color, MathUtils } from 'three/webgpu';

// Decorative illustration only. No scan data or provider calls.
async function mountHero() {
 const host=document.querySelector('.film-stage');
 const reduced=matchMedia('(prefers-reduced-motion: reduce)');
 if(!host || reduced.matches || navigator.connection?.saveData) return;
 let renderer, disposed=false, visible=true, previous=0, elapsed=0, running=false;
 let targetX=0,targetY=0,slowFrames=0,quality= Math.min(devicePixelRatio,innerWidth<700?1:1.5);
 const scene=new Scene(), rig=new Group();scene.add(rig);
 const camera=new PerspectiveCamera(42,1,.1,100);camera.position.z=9;
 const materials=[],geometries=[];
 function lines(vertices,color,opacity){const g=new BufferGeometry();g.setAttribute('position',new Float32BufferAttribute(vertices,3));geometries.push(g);const m=new LineBasicMaterial({color,transparent:true,opacity,depthWrite:false});materials.push(m);const line=new LineSegments(g,m);rig.add(line);return line;}
 const rings=[];
 for(let r=0;r<4;r++){
  const v=[],radius=2.5+r*.2;
  for(let i=0;i<160;i++){const a=i/160*Math.PI*2,b=(i+1)/160*Math.PI*2;v.push(Math.cos(a)*radius,Math.sin(a)*radius,0,Math.cos(b)*radius,Math.sin(b)*radius,0);}
  const ring=lines(v,r===1?0xff7543:0xff4500,r===1?.65:.22);
  ring.rotation.x=[.25,1.0,-.65,.08][r];ring.rotation.y=[-.3,.15,.55,0][r];rings.push(ring);
 }
 const count=innerWidth<700?40:80,positions=[],links=[];
 for(let i=0;i<count;i++){const a=i*2.39996323,y=1-2*(i+.5)/count,rad=Math.sqrt(1-y*y);positions.push([Math.cos(a)*rad*2.65,y*2.65,Math.sin(a)*rad*2.65]);}
 const connectionDistance=count<80?1.5:1.05;
 for(let i=0;i<count;i++)for(let j=i+1;j<count;j++){const a=positions[i],b=positions[j];if(Math.hypot(a[0]-b[0],a[1]-b[1],a[2]-b[2])<connectionDistance)links.push(...a,...b);}
 const network=lines(links,0xe5683a,.19);
 const geo=new SphereGeometry(.025,6,4),mat=new MeshBasicMaterial({color:0xffffff});geometries.push(geo);materials.push(mat);
 const nodes=new InstancedMesh(geo,mat,count),dummy=new Object3D();
 positions.forEach((p,i)=>{dummy.position.set(...p);dummy.scale.setScalar(i%9===0?1.9:1);dummy.updateMatrix();nodes.setMatrixAt(i,dummy.matrix);nodes.setColorAt(i,new Color(i%9===0?0xffaa77:0xf04b20));});rig.add(nodes);
 function stop(){if(renderer){renderer.setAnimationLoop(null);running=false;previous=0;}}
 function fail(){if(disposed)return;disposed=true;stop();host.classList.remove('three-ready');host.dataset.renderer='fallback';renderer?.domElement.remove();resizeObserver?.disconnect();observer?.disconnect();mutation?.disconnect();geometries.forEach(g=>g.dispose());materials.forEach(m=>m.dispose());renderer?.dispose();}
 let resizeObserver,observer,mutation;
 function size(){if(!renderer||disposed)return;const w=host.clientWidth,h=host.clientHeight;renderer.setPixelRatio(quality);renderer.setSize(w,h,false);camera.aspect=w/h;camera.position.z=w<700?11:9;camera.updateProjectionMatrix();if(renderer.hasInitialized()&&!running){try{renderer.render(scene,camera);}catch{fail();}}}
 function render(now){if(disposed)return;const dt=previous?Math.min((now-previous)/1000,.05):0;previous=now;elapsed+=dt;
  rig.rotation.y=MathUtils.damp(rig.rotation.y,targetX+Math.sin(elapsed*.08)*.18,4,dt);rig.rotation.x=MathUtils.damp(rig.rotation.x,targetY,4,dt);
  nodes.rotation.y=network.rotation.y=elapsed*.035;rings[1].rotation.z=elapsed*.045;rings[2].rotation.z=-elapsed*.03;
  // Reduce fill-rate only after sustained slow frames, never resize every frame.
  if(dt>.025)slowFrames++;else slowFrames=Math.max(0,slowFrames-1);
  if(slowFrames>90&&quality>.75){quality=Math.max(.75,quality-.25);size();slowFrames=0;}
  try{renderer.render(scene,camera);}catch{fail();}
 }
 function sync(){if(disposed)return;const active=visible&&!document.hidden&&!reduced.matches&&!document.body.classList.contains('paused');if(active&&!running){previous=0;running=true;renderer.setAnimationLoop(render);}else if(!active)stop();}
 try{
  renderer=new WebGPURenderer({alpha:true,antialias:quality<=1,powerPreference:'low-power'});
  renderer.setClearColor(0x000000,0);renderer.domElement.className='three-hero';renderer.domElement.setAttribute('aria-hidden','true');
  await renderer.init();size();await renderer.compileAsync(scene,camera);renderer.render(scene,camera);
  host.prepend(renderer.domElement);host.classList.add('three-ready');host.dataset.renderer=renderer.backend.isWebGPUBackend?'webgpu':'webgl2';
  renderer.domElement.addEventListener('webglcontextlost',e=>{e.preventDefault();fail();});
  resizeObserver=new ResizeObserver(size);resizeObserver.observe(host);
  observer=new IntersectionObserver(entries=>{visible=entries[0].isIntersecting;sync();});observer.observe(host);
  mutation=new MutationObserver(sync);mutation.observe(document.body,{attributes:true,attributeFilter:['class']});
  document.addEventListener('visibilitychange',sync);reduced.addEventListener('change',sync);
  host.addEventListener('pointermove',e=>{if(e.pointerType==='mouse'){targetX=(e.clientX/innerWidth-.5)*.35;targetY=(e.clientY/innerHeight-.5)*.2;}},{passive:true});
  host.addEventListener('pointerleave',()=>{targetX=targetY=0;});
  addEventListener('pagehide',e=>{if(!e.persisted)fail();else stop();});addEventListener('pageshow',sync);sync();
 }catch{fail();}
}
if('requestIdleCallback' in window)requestIdleCallback(()=>mountHero(),{timeout:1800});else setTimeout(mountHero,350);
