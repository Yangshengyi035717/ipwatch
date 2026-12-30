'use strict';
// 在首屏绘制前恢复明暗和配色，两项偏好互不覆盖。
(() => {
  const root=document.documentElement,modeKey='ipwatch-theme',accentKey='ipwatch-accent';
  const palettes=new Map([
    ['mint','薄荷绿'],['blue','深海蓝'],['violet','鸢尾紫'],
    ['orange','落日橙'],['rose','蔷薇粉'],['slate','石墨灰']
  ]);
  let dialog,canSave=true;
  function read(key){
    try{return localStorage.getItem(key)}catch{canSave=false}
  }
  function syncControls(){
    const {theme,accent}=root.dataset,light=theme==='light',label=light?'深色模式':'白天模式';
    document.querySelector('meta[name=theme-color]').content=getComputedStyle(root).getPropertyValue('--bg').trim();
    for(const button of document.querySelectorAll('[data-theme-toggle]')){
      button.title='切换到'+label;
      button.setAttribute('aria-label',button.title);
      button.querySelector('i').dataset.i=light?'moon':'sun';
      button.querySelector('span').textContent=label;
    }
    for(const button of document.querySelectorAll('[data-palette-open]')){
      button.title='主题配色：'+palettes.get(accent);
      button.setAttribute('aria-label',button.title);
    }
    document.querySelector('.currentPalette').textContent=palettes.get(accent);
    for(const input of dialog.querySelectorAll('input')){
      input.checked=input.value===(input.name==='palette'?accent:theme);
    }
    if(!canSave)document.getElementById('paletteHint').textContent='浏览器未允许保存，仅本页生效';
  }
  function apply(mode,color){
    const theme=mode==='light'?'light':'dark',accent=palettes.has(color)?color:'mint';
    if(root.dataset.theme===theme&&root.dataset.accent===accent)return;
    root.dataset.theme=theme;
    root.dataset.accent=accent;
    document.querySelector('meta[name=color-scheme]').content=theme;
    if(dialog)syncControls();
    window.dispatchEvent(new Event('themechange'));
  }
  function select(key,value){
    try{localStorage.setItem(key,value)}catch{canSave=false}
    if(key===modeKey)apply(value,root.dataset.accent);
    else apply(root.dataset.theme,value);
  }
  apply(read(modeKey),read(accentKey));
  window.addEventListener('storage',event=>{
    if(event.key===modeKey||event.key===accentKey||event.key===null)apply(read(modeKey),read(accentKey));
  });
  document.addEventListener('DOMContentLoaded',()=>{
    dialog=document.getElementById('paletteDialog');
    // 仅用上方固定色板建立选项，不把存储值拼进页面或样式。
    document.getElementById('paletteOptions').innerHTML=Array.from(palettes,([id,name])=>
      '<label data-accent="'+id+'"><input class="srOnly" type="radio" name="palette" value="'+id+'">'+
      '<span class="sample" aria-hidden="true"><i></i><i></i><i></i></span>'+
      '<span class="sampleName">'+name+'</span></label>').join('');
    syncControls();
    dialog.addEventListener('change',({target})=>{
      select(target.name==='palette'?accentKey:modeKey,target.value);
    });
    document.addEventListener('click',event=>{
      if(event.target.closest('[data-theme-toggle]'))select(modeKey,root.dataset.theme==='light'?'dark':'light');
      if(event.target.closest('[data-palette-open]')){
        dialog.showModal();
        dialog.querySelector('[name=palette]:checked').focus({preventScroll:true});
      }
    });
  });
})();
