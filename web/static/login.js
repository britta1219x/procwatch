'use strict';
const form=document.querySelector('#login-form'),message=document.querySelector('#login-message'),button=document.querySelector('#login-button');
(async()=>{
  try {
    const response=await fetch('/api/auth/session',{cache:'no-store'}),session=await response.json();
    if(!response.ok)throw new Error(session.error||'账号状态不可读取');
    if(session.authenticated){location.replace('/overview.html');return;}
    if(!session.configured){document.querySelector('#setup-help').hidden=false;button.disabled=true;message.textContent='请先创建管理员账号。';}
    else message.textContent='请输入本机控制台账号与密码。';
  }catch(error){button.disabled=true;message.textContent=error.message;}
})();
form.addEventListener('submit',async event=>{
  event.preventDefault();button.disabled=true;message.textContent='正在登录…';
  const password=document.querySelector('#password');
  try {
    const response=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json','X-ProcWatch-Login':'1'},body:JSON.stringify({username:document.querySelector('#username').value,password:password.value})});
    password.value='';const result=await response.json();
    if(!response.ok)throw new Error(result.error||'登录失败');
    location.replace('/overview.html');
  }catch(error){password.value='';message.textContent=error.message;button.disabled=false;}
});
