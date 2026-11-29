/* Participant experience: only the matching AES-GCM key in the URL fragment can open a letter. */
(function(){
  'use strict';
  const core=window.SantaCore,i18n=window.SantaI18n,byId=id=>document.getElementById(id);
  let result=null;
  let previews=[];
  const openLetters = new Set();
  function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;}
  function clearPreviewUrls(){for(const url of previews)URL.revokeObjectURL(url);previews=[];}
  function status(key,isError=false){const node=byId('status');node.classList.remove('hidden');node.classList.toggle('error',isError);node.dataset.messageKey=key;node.textContent=i18n.t(key);}
  function verifyResult(data){
    if(!data || ![1,2].includes(data.version)||typeof data.giver!=='string'||!Array.isArray(data.recipients)||data.recipients.length!==2)throw new Error('Bad invitation payload');
    for(const r of data.recipients){
      if (!r || typeof r.name !== 'string') throw new Error('Bad recipient data');
      const versions = data.version === 1 ? [r.letter] : [r.letters?.fr, r.letters?.de];
      for (const letter of versions) {
        if (!letter || typeof letter.filename !== 'string' || typeof letter.data !== 'string') throw new Error('Bad letter data');
        if (!['text/plain','application/pdf','image/png','image/jpeg','image/webp'].includes(letter.mime)) throw new Error('Unsupported letter type');
      }
    }
  }
  function makeLetterPanel(letter,index){
    const wrapper=el('div','letter-panel hidden');wrapper.id='letter-'+index;
    const filename=el('div','letter-filename',i18n.t('letterFilename',{filename:letter.filename}));wrapper.append(filename);
    let blob;
    // Decode only after opening a recipient's letter; files are already decrypted in memory.
    const body=core.fromBase64Url(letter.data);
    blob=new Blob([body],{type:letter.mime});
    if(letter.mime==='text/plain'){
      const text=new TextDecoder('utf-8',{fatal:false}).decode(body);
      wrapper.append(el('div','letter-text',text));
    }else if(letter.mime.startsWith('image/')){
      const img=el('img','letter-image');const url=URL.createObjectURL(blob);previews.push(url);
      img.src=url;img.alt=i18n.t('letterFilename',{filename:letter.filename});wrapper.append(img);
    }else if(letter.mime==='application/pdf'){
      const frame=el('iframe','letter-pdf');const url=URL.createObjectURL(blob);previews.push(url);
      frame.src=url;frame.title=i18n.t('letterFilename',{filename:letter.filename});frame.setAttribute('sandbox','');
      wrapper.append(frame);
    }else wrapper.append(el('p',null,i18n.t('noPreview')));
    wrapper.append(el('p','letter-note',i18n.t('letterOriginal')));
    return wrapper;
  }
  function renderResult(){
    if(!result)return;
    clearPreviewUrls();
    byId('heroTitle').textContent=i18n.t('hello',{name:result.giver});
    byId('heroDescription').textContent=i18n.t('unwrapped');
    const parent=byId('recipients');parent.replaceChildren();
    result.recipients.forEach((recipient,index)=>{
      const letter = result.version === 1 ? recipient.letter : recipient.letters[i18n.language];
      const card=el('article','recipient-card');card.append(el('div','person-star','✧'));
      card.append(el('div','recipient-number',i18n.t('recipientLabel',{number:index+1})));
      card.append(el('h3','recipient-name',recipient.name));
      const hint = typeof recipient.otherGiverName === 'string' && recipient.otherGiverName
        ? i18n.t('otherGiverHint', {giver: recipient.otherGiverName, recipient: recipient.name})
        : i18n.t('recipientHint');
      card.append(el('p',null,hint));
      const actions=el('div','recipient-actions');
      const reveal=el('button','button button-primary');reveal.type='button';
      reveal.setAttribute('aria-controls','letter-'+index);
      const downloadBtn=el('button','button button-outline',i18n.t('downloadLetter'));downloadBtn.type='button';
      let panel = null;
      function updatePreview() {
        const open = openLetters.has(index);
        if (open && !panel) {
          panel = makeLetterPanel(letter, index);
          card.append(panel);
        }
        if (panel) panel.classList.toggle('hidden', !open);
        reveal.textContent = i18n.t(open ? 'closeLetter' : 'openLetter');
        reveal.setAttribute('aria-expanded', String(open));
      }
      reveal.addEventListener('click',()=>{
        if (openLetters.has(index)) openLetters.delete(index);
        else openLetters.add(index);
        updatePreview();
      });
      downloadBtn.addEventListener('click',()=>{
        const data=core.fromBase64Url(letter.data);
        core.download(new Blob([data],{type:letter.mime}),letter.filename);
      });
      actions.append(reveal,downloadBtn);card.append(actions);parent.append(card);
      updatePreview();
    });
  }
  async function openInvitation(){
    const args=new URLSearchParams(location.hash.replace(/^#/,''));
    const id=args.get('id'),key=args.get('key');
    if(!id&&!key){
      if(location.hash)status('invalidLink',true);
      return;
    }
    if(!id||!key||!/^[A-Za-z0-9_-]{16,64}$/.test(id)||!/^[A-Za-z0-9_-]{43}$/.test(key)){
      status('invalidLink',true);return;
    }
    if(!window.isSecureContext||!crypto||!crypto.subtle){status('insecureError',true);return;}
    status('loading');
    let response;
    try{
      const fileUrl=new URL('data/'+id+'.json',document.baseURI);
      response=await fetch(fileUrl.toString(),{credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'});
      if(!response.ok){status(response.status===404?'fileMissing':'encryptedError',true);return;}
      const encrypted=await response.json();
      const data=await core.decrypt(encrypted,id,key);
      verifyResult(data);
      if(data.giver===data.recipients[0].name||data.giver===data.recipients[1].name||data.recipients[0].name===data.recipients[1].name)throw new Error('Bad assignment');
      result=data;
      byId('status').classList.add('hidden');
      byId('result').classList.remove('hidden');
      renderResult();
    }catch(e){status('encryptedError',true);}
  }
  function start(){
    i18n.start();
    const chosen=new URLSearchParams(location.hash.replace(/^#/,''));
    const requested=chosen.get('lang');if(i18n.languages.includes(requested))i18n.setLanguage(requested);
    i18n.onChange(()=>{if(result)renderResult();else {
      const node=byId('status');if(node.dataset.messageKey)status(node.dataset.messageKey,node.classList.contains('error'));
    }});
    openInvitation();
    window.addEventListener('pagehide',clearPreviewUrls);
  }
  document.addEventListener('DOMContentLoaded',start);
})();
