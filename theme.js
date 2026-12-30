'use strict';
// 在页面绘制前恢复本站的配色偏好，不依赖登录状态。
(() => {
  const key='ipwatch-theme',root=document.documentElement;
  function syncButtons(){
    const light=root.dataset.theme==='light',label=light?'深色模式':'白天模式';
    for(const button of document.querySelectorAll('[data-theme-toggle]')){
      button.title='切换到'+label;
      button.setAttribute('aria-label',button.title);
      button.querySelector('i').dataset.i=light?'moon':'sun';
      button.querySelector('span').textContent=label;
    }
  }
  function apply(value){
    const theme=value==='light'?'light':'dark';
    if(root.dataset.theme===theme)return;
    root.dataset.theme=theme;
    document.querySelector('meta[name=color-scheme]').content=theme;
    document.querySelector('meta[name=theme-color]').content=theme==='light'?'#f3f6fa':'#090e15';
    syncButtons();
    window.dispatchEvent(new Event('themechange'));
  }
  let initial;
  try{initial=localStorage.getItem(key)}catch{}
  apply(initial);
  document.addEventListener('DOMContentLoaded',syncButtons);
  document.addEventListener('click',event=>{
    if(!event.target.closest('[data-theme-toggle]'))return;
    apply(root.dataset.theme==='light'?'dark':'light');
    try{localStorage.setItem(key,root.dataset.theme)}catch{} // 禁用存储时仍可在当前页面切换。
  });
  window.addEventListener('storage',event=>{
    if(event.key===key||event.key===null)apply(event.newValue);
  });
})();
