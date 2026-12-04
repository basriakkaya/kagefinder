// Kayıtlı temayı sayfa boyanmadan önce uygular; geçerli adlar app.js içindeki THEMES ile aynıdır.
(function(){var t='kara';try{var v=JSON.parse(localStorage.getItem('kf.theme'));if(v==='kara'||v==='yesil')t=v}catch(e){}document.documentElement.dataset.theme=t})();
