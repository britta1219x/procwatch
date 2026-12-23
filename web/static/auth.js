'use strict';
(()=>{
  const originalFetch=window.fetch.bind(window);
  let leaving=false;
  function loginRequired(){
    if(leaving)return;leaving=true;
    // Clear rendered private records before navigating after expiry/logout in another tab.
    document.querySelector('main')?.replaceChildren();location.replace('/login.html');
  }
  window.fetch=async(...args)=>{
    const response=await originalFetch(...args);
    const target=args[0] instanceof Request?args[0].url:String(args[0]);
    const url=new URL(target,location.href);
    if(response.status===401&&url.origin===location.origin&&url.pathname.startsWith('/api/'))loginRequired();
    return response;
  };
  const main=document.querySelector('main'),bar=document.createElement('div');
  bar.className='console-account';bar.setAttribute('aria-label','当前登录账号');main?.prepend(bar);
  const label=document.createElement('span'),logout=document.createElement('button');
  label.textContent='正在检查登录…';logout.textContent='退出登录';logout.disabled=true;bar.append(label,logout);
  let session=null;
  async function check(){
    try{
      const response=await originalFetch('/api/auth/session',{cache:'no-store'}),value=await response.json();
      if(!response.ok){label.textContent=value.error||'账号状态不可用';logout.disabled=true;return;}
      if(!value.authenticated){loginRequired();return;}
      session=value;label.textContent=`${value.username} · ${value.role==='admin'?'管理员':'只读账号'}`;logout.disabled=false;
    }catch(error){label.textContent='连接失败，请检查本机服务';logout.disabled=true;}
  }
  logout.addEventListener('click',async()=>{
    logout.disabled=true;
    try{
      const response=await originalFetch('/api/auth/logout',{method:'POST',headers:{'X-ProcWatch-Logout-CSRF':session.logout_csrf}});
      if(response.ok||response.status===401){loginRequired();return;}
      label.textContent='退出失败，请刷新后重试';logout.disabled=false;
    }catch(error){label.textContent='退出失败，连接不可用';logout.disabled=false;}
  });
  check();setInterval(check,60000);
  window.addEventListener('pageshow',event=>{if(event.persisted)check();});
})();
