 (async()=>{
const T=performance.now();
console.group("ðŸ”´ RECON Î© v8 â€” Security Team Intelligence");

// â”€â”€ HOOK LAYER â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
if(!window._rSockHooked){const O=window.WebSocket;window._rSocks=window._rSocks||[];window.WebSocket=function(...a){window._rSocks.push({url:a[0],proto:a[1],ts:Date.now(),token_in_url:/token|auth|jwt|key|session/i.test(a[0])});return new O(...a)};Object.assign(window.WebSocket,O);window._rSockHooked=1}
if(!window._rFetchHooked){window._rRequests=window._rRequests||[];const OF=window.fetch;window.fetch=function(...a){const u=typeof a[0]==='string'?a[0]:a[0]?.url;let b=a[1]?.body;if(typeof b==='string'&&b[0]==='{')try{b=JSON.parse(b)}catch(e){}window._rRequests.push({t:'fetch',url:String(u).split('?')[0],m:a[1]?.method||'GET',h:a[1]?.headers||null,b:b||null});return OF.apply(this,a)};const OX=XMLHttpRequest.prototype;const oo=OX.open,os=OX.send;OX.open=function(m,u){this._rm=m;this._ru=String(u).split('?')[0];return oo.apply(this,arguments)};OX.send=function(b){let p=b;if(typeof p==='string'&&p[0]==='{')try{p=JSON.parse(p)}catch(e){}window._rRequests.push({t:'xhr',url:this._ru,m:this._rm,b:p||null});return os.apply(this,arguments)};window._rFetchHooked=1}
if(!window._rMutHooked){window._rDomMuts=[];const mo=new MutationObserver(ms=>ms.forEach(m=>{if(m.type==='childList')[...m.addedNodes].forEach(n=>{if(n.tagName&&/script|iframe/i.test(n.tagName))window._rDomMuts.push({tag:n.tagName,src:n.src||n.srcdoc?.slice(0,80)||''})})}));mo.observe(document,{childList:true,subtree:true});window._rMutHooked=1}
if(!window._rMsgHooked){window._rPostMessages=[];window.addEventListener('message',e=>{window._rPostMessages.push({origin:e.origin,data:typeof e.data==='object'?JSON.stringify(e.data).slice(0,200):String(e.data).slice(0,200),ts:Date.now()})});window._rMsgHooked=1}
// Timer override tracking â€” detect countdown/lockout timers manipulable by client
if(!window._rTimerHooked){window._rTimers=[];const OST=window.setTimeout,OSI=window.setInterval;window.setTimeout=function(fn,ms,...a){const id=OST.apply(this,[fn,ms,...a]);if(ms>1000)window._rTimers.push({type:'timeout',ms,id,stack:(new Error).stack?.split('\n')[2]?.trim()?.slice(0,80)||null});return id};window.setInterval=function(fn,ms,...a){const id=OSI.apply(this,[fn,ms,...a]);if(ms>1000)window._rTimers.push({type:'interval',ms,id,stack:(new Error).stack?.split('\n')[2]?.trim()?.slice(0,80)||null});return id};window._rTimerHooked=1}

// â”€â”€ UTILS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const $=s=>{try{return document.querySelector(s)}catch(e){return null}};
const $$=s=>{try{return[...document.querySelectorAll(s)]}catch(e){return[]}};
const $$ctx=(s,ctx=document)=>{try{return[...ctx.querySelectorAll(s)]}catch(e){return[]}};
const get=async(u,ms=2500)=>Promise.race([fetch(u,{credentials:'include'}),new Promise((_,r)=>setTimeout(()=>r(new Error('TO')),ms))]);
const safe=async fn=>{try{return await fn()}catch(e){return`ERR:${e.message}`}};

const decJwt=t=>{try{const b=t.split('.')[1].replace(/-/g,'+').replace(/_/g,'/');return JSON.parse(decodeURIComponent(atob(b).split('').map(c=>'%'+('00'+c.charCodeAt(0).toString(16)).slice(-2)).join('')))}catch(e){return null}};
const jwtExpDelta=claims=>{if(!claims?.exp)return null;const s=Math.round((claims.exp*1000-Date.now())/1000);return{expires_in_seconds:s,expired:s<0,human:s<0?`EXPIRED ${Math.abs(s)}s ago`:`valid ${s}s`}};

const sanitize=(v,d=0,mx=4)=>{
  if(v===null)return null;if(v===undefined)return;
  const t=typeof v;
  if(t==='function')return`[fn:${v.name||'anon'}]`;
  if(t==='boolean'||t==='number')return v;
  if(t==='string')return v.slice(0,120);
  if(v instanceof RegExp)return v.toString();
  if(v instanceof Error)return`[Err:${v.message}]`;
  if(v instanceof Element)return`[${v.tagName}#${v.id||''}${v.className?'.'+String(v.className).split(' ')[0]:''}]`;
  if(v instanceof Window)return'[Window]';
  if(d>=mx)return Array.isArray(v)?`[Array(${v.length})]`:`[Obj:${Object.keys(v).slice(0,5).join(',')}]`;
  if(Array.isArray(v))return v.slice(0,20).map(x=>sanitize(x,d+1,mx));
  if(t==='object'){try{const ks=Object.keys(v);const o={};ks.slice(0,30).forEach(k=>{try{o[k]=sanitize(v[k],d+1,mx)}catch(e){o[k]='[err]'}});if(ks.length>30)o.__trunc=`+${ks.length-30}`;return o}catch(e){return'[unserializable]'}}
  return String(v).slice(0,120);
};

// â”€â”€ FRAMEWORK & RUNTIME DETECTION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const fw={};

// React
fw.react=!!(window.__REACT_DEVTOOLS_GLOBAL_HOOK__||$('[data-reactroot]'));
if(fw.react){try{const fk=Object.keys(window).find(k=>k.startsWith('__reactFiber')||k.startsWith('__reactInternalInstance'));if(fk){const fiber=window[fk];fw.react_fiber_root=sanitize(fiber?.memoizedState?.element?.type?.name||fiber?.type?.name||null)}}catch(e){}}
fw.react_dsihtml=null;
try{
  const found=[];
  const walkFiber=fiber=>{if(!fiber)return;try{if(fiber.memoizedProps?.dangerouslySetInnerHTML)found.push({type:fiber.type||'unknown',html:(fiber.memoizedProps.dangerouslySetInnerHTML.__html||'').slice(0,80)});walkFiber(fiber.child);walkFiber(fiber.sibling)}catch(e){}};
  const root=$('[data-reactroot]')||document.getElementById('root')||document.getElementById('app');
  if(root){const rk=Object.keys(root).find(k=>k.startsWith('__reactFiber'));if(rk)walkFiber(root[rk]);}
  if(found.length)fw.react_dsihtml=found.slice(0,10);
}catch(e){}

// Next.js
fw.next=null;
if(window.__NEXT_DATA__){fw.next={buildId:window.__NEXT_DATA__.buildId,page:window.__NEXT_DATA__.page,query:window.__NEXT_DATA__.query,runtimeConfig:window.__NEXT_DATA__.runtimeConfig||null,props_keys:Object.keys(window.__NEXT_DATA__.props||{}),env:window.__NEXT_DATA__.env||null,gssp:window.__NEXT_DATA__.gssp||false,gip:window.__NEXT_DATA__.gip||false}}
if(window.next?.version)fw.next_version=window.next.version;
if(window.next?.router){fw.next_router={asPath:window.next.router.asPath,pathname:window.next.router.pathname,query:window.next.router.query,locale:window.next.router.locale,isFallback:window.next.router.isFallback}}

// Vue
fw.vue=null;
if(window.__VUE__||$('[data-v-app]')){fw.vue={version:window.Vue?.version||'detected'};try{const va=$('[data-v-app]');if(va?.__vue_app__){const app=va.__vue_app__;fw.vue.config=sanitize(app.config?.globalProperties?.$route||null);fw.vue.store=sanitize(app.config?.globalProperties?.$store?.state||null,0,3)}}catch(e){}}

// Nuxt
fw.nuxt=null;
if(window.__NUXT__){fw.nuxt={state:sanitize(window.__NUXT__.state||null,0,3),config:sanitize(window.__NUXT__.config||null),serverRendered:window.__NUXT__.serverRendered}}

// Angular
fw.angular=null;
if(window.ng||$('[ng-version]')){fw.angular={version:$('[ng-version]')?.getAttribute('ng-version')||'detected'};try{const el=$('[ng-version]')||document.body;fw.angular.injector=sanitize(window.ng?.probe?.(el)?.injector?.get?.('Router')?.url||null)}catch(e){}}

// Three.js
fw.three=null;
if(window.THREE){fw.three={version:window.THREE.REVISION,renderers:[]};try{$$('canvas').forEach(c=>{const rend=c.__three||c._renderer;if(rend)fw.three.renderers.push({type:rend.constructor.name,size:`${rend.domElement?.width}x${rend.domElement?.height}`})});['scene','camera','renderer','mesh','geometry','material'].forEach(k=>{if(window[k])fw.three[`global_${k}`]=sanitize(window[k],0,2)})}catch(e){}}

// Babylon.js / Phaser
fw.babylon=window.BABYLON?{version:window.BABYLON.Engine?.Version||'detected',engines:window.BABYLON.Engine?.Instances?.length||0}:null;
fw.phaser=window.Phaser?{version:window.Phaser.VERSION,games:sanitize(window.Phaser.GAMES||null)}:null;

// Svelte
fw.svelte=null;
if(window.__svelte||$$('[data-svelte-h],[class*="svelte-"]').length){fw.svelte={version:window.__svelte?.v||'detected',stores:Object.keys(window).filter(k=>window[k]&&typeof window[k].subscribe==='function'&&typeof window[k].set==='function').slice(0,10)}}
// Remix
fw.remix=null;
if(window.__remixContext||window.__remixRouteModules){fw.remix={route_data:sanitize(window.__remixContext?.routeData||null,0,3),manifest:sanitize(window.__remixContext?.manifest?.routes?Object.keys(window.__remixContext.manifest.routes):null),future:sanitize(window.__remixContext?.future||null)}}
// Gatsby
fw.gatsby=null;
if(window.___gatsby||window.___loader){fw.gatsby={build_id:window.___gatsby?.buildId||null,page_data:sanitize(window.___loader?.pageDataDb||null,0,2)}}
// Ember
fw.ember=null;
if(window.Ember||window.EmberENV){fw.ember={version:window.Ember?.VERSION||'detected',env:sanitize(window.EmberENV||null,0,2),app:window.Ember?.Application?.__instances__?.[0]?.toString()||null}}
// Alpine.js
fw.alpine=null;
if(window.Alpine){fw.alpine={version:window.Alpine.version||'detected',stores:sanitize(window.Alpine.$store||null,0,2)}}
// HTMX
fw.htmx=null;
if(window.htmx){fw.htmx={version:window.htmx.version||'detected',config:sanitize(window.htmx.config||null)}}
// Astro
fw.astro=null;
if($$('astro-island,[data-astro-cid]').length){fw.astro={islands:$$('astro-island').length,props:$$('astro-island').slice(0,5).map(el=>({component:el.getAttribute('component-url'),props:el.getAttribute('props')?.slice(0,80)||null}))}}
// SolidJS
fw.solid=null;
if(window._$HY||$$('[data-hk]').length){fw.solid={version:'detected',hydration:sanitize(window._$HY||null,0,2)}}
// Lit
fw.lit=null;
if(customElements&&customElements.__litElementPolyfill||$$('[_$litPart$]').length){fw.lit='detected'}

// Redux
fw.redux=null;
const reduxStore=window.__REDUX_STORE__||window.store||window.Store;
if(reduxStore?.getState){try{const rs=reduxStore.getState();fw.redux={keys:Object.keys(rs).slice(0,40),auth:sanitize(rs.auth||rs.user||rs.session||rs.currentUser||null,0,4),features:sanitize(rs.features||rs.flags||rs.featureFlags||null,0,3),permissions:sanitize(rs.permissions||rs.roles||rs.acl||null,0,3)}}catch(e){fw.redux=`ERR:${e.message}`}}

// Zustand / MobX
fw.zustand=Object.keys(window).filter(k=>{try{const v=window[k];return v&&typeof v==='object'&&typeof v.getState==='function'&&typeof v.subscribe==='function'&&!v.dispatch}catch(e){return false}}).map(k=>({key:k,state:sanitize(window[k].getState(),0,3)}));
fw.mobx=window.mobx?{version:window.mobx.VERSION}:null;

// GraphQL clients
fw.graphql={};
if(window.__APOLLO_CLIENT__){const ac=window.__APOLLO_CLIENT__;fw.graphql.apollo={queries:sanitize(ac.queryManager?.queries||null,0,2)};try{fw.graphql.apollo.cache_keys=Object.keys(ac.cache?.data?.data||{}).slice(0,50)}catch(e){}}
if(window.urqlClient||window.__URQL_CLIENT__)fw.graphql.urql='detected';
if(window.relay||window.__RELAY_STORE__)fw.graphql.relay=sanitize(window.__RELAY_STORE__||null,0,2);

// Shopify
fw.shopify=null;
if(window.Shopify){fw.shopify={shop:window.Shopify.shop,currency:window.Shopify.currency,country:window.Shopify.country,theme:{id:window.Shopify.theme?.id,name:window.Shopify.theme?.name,role:window.Shopify.theme?.role},customerId:window.Shopify.customerId||null,customerEmail:window.Shopify.customerEmail||null,checkoutToken:window.Shopify.checkoutToken||null,apiFeatures:window.Shopify.apiFeatures||null,routes:window.Shopify.routes||null,modules:window.Shopify.modules||null,locale:window.Shopify.locale,analytics:sanitize(window.Shopify.analytics||null,0,2)}}
try{const cj=$('#cart-json')||$('[data-cart]');if(cj)fw.shopify_cart=JSON.parse(cj.textContent||cj.dataset.cart||'{}');const pj=$('#ProductJson-product-template')||$('[data-product-json]')||$('#product-json');if(pj)fw.shopify_product=JSON.parse(pj.textContent||pj.dataset.productJson||'{}')}catch(e){}

// WordPress / WooCommerce
fw.wordpress=null;
if(window.wp||$('meta[name="generator"][content*="WordPress"]')){fw.wordpress={version:$('meta[name="generator"]')?.content||'detected',nonce:window.wc_cart_params?.nonce||window.wp?.apiFetch?.nonceMiddleware||null,rest_url:window.wpApiSettings?.root||window.wc?.wcApiSettings?.root||null,user_id:window.wc_cart_params?.user_id||null,ajaxUrl:window.woocommerce_params?.ajax_url||window.ajaxurl||null}}

// Drupal
fw.drupal=null;
if(window.Drupal||window.drupalSettings||$$('[data-drupal-selector],[data-drupal-link-system-path]').length||performance.getEntriesByType('resource').some(r=>/\/sites\/(default|all)\//.test(r.name))){fw.drupal={version:$('meta[name="generator"]')?.content?.match(/Drupal (\S+)/)?.[1]||'detected',settings:sanitize(window.drupalSettings||null,0,3),ajax_url:window.drupalSettings?.path?.baseUrl||null,theme:window.drupalSettings?.ajaxPageState?.theme||null,csrf:window.drupalSettings?.csrf_token||null}}
// Joomla
fw.joomla=null;
if(window.Joomla||$$('[class*="com_content"],[id="jsn-master"]').length||performance.getEntriesByType('resource').some(r=>/\/media\/jui\//.test(r.name))){fw.joomla={version:$('meta[name="generator"]')?.content||'detected',option:new URLSearchParams(location.search).get('option')||null,csrf:window.Joomla?.getOptions?.('csrf.token')||null,api:window.Joomla?.options?.system?.paths?.base||null}}
// Magento / Adobe Commerce
fw.magento=null;
if(window.Magento||window.require?.s?.contexts?._?.config?.baseUrl?.includes('static/version')||$$('[data-mage-init],[data-bind="scope:"]').length){fw.magento={version:window.Magento?.VERSION||'detected',store_code:window.checkoutConfig?.storeCode||null,base_url:window.BASE_URL||null,form_key:$('[name="form_key"]')?.value||null,checkout_config:sanitize(window.checkoutConfig||null,0,3)}}
// Ghost
fw.ghost=null;
if($('meta[name="generator"][content*="Ghost"]')||window.ghost){fw.ghost={version:$('meta[name="generator"]')?.content||window.ghost?.version||'detected'}}
// Webflow
fw.webflow=null;
if(window.Webflow||$$('[data-wf-page],[data-wf-site]').length){fw.webflow={page_id:$('[data-wf-page]')?.dataset?.wfPage||null,site_id:$('[data-wf-site]')?.dataset?.wfSite||null,ix2:!!window.Webflow?.push,version:window.Webflow?.require?.('webflow-i18n')?.version||null}}
// Squarespace
fw.squarespace=null;
if(window.Squarespace||window.Static?.SQUARESPACE_CONTEXT||$$('[data-block-type]').length&&$$('link[href*="squarespace"]').length){fw.squarespace={context:sanitize(window.Static?.SQUARESPACE_CONTEXT||null,0,3),collection:sanitize(window.Static?.SQUARESPACE_CONTEXT?.collection||null,0,2)}}
// Wix
fw.wix=null;
if(window.wixBiSession||window.wixPerformanceMeasurements||performance.getEntriesByType('resource').some(r=>/static\.wixstatic\.com/.test(r.name))){fw.wix={bi_session:sanitize(window.wixBiSession||null,0,2),perf:sanitize(window.wixPerformanceMeasurements||null,0,2)}}
// PrestaShop
fw.prestashop=null;
if(window.prestashop||$$('[id*="prestashop"]').length){fw.prestashop={store:sanitize(window.prestashop?.store||null,0,2),cart:sanitize(window.prestashop?.cart||null,0,3),customer:sanitize(window.prestashop?.customer||null,0,2),token:window.prestashop?.static_token||null}}
// HubSpot CMS
fw.hubspot=null;
if(window._hsq||window.HubSpotConversations||$$('[data-hs-forms-root]').length){fw.hubspot={portal_id:window._hsq?.find?.(a=>a[0]==='setPortalId')?.[1]||null,conv:!!window.HubSpotConversations,forms:$$('[data-hs-forms-root]').length}}

// Stripe / Socket.io / Firebase / Sentry / Datadog
fw.stripe=null;
if(window.Stripe||$$('[data-stripe]').length){fw.stripe={pk_key:$$('script').map(s=>s.src||s.textContent).join(' ').match(/pk_(test|live)_[a-zA-Z0-9]{20,}/)?.[0]||null,stripe_obj:window.Stripe?'loaded':null}}
fw.socketio=null;
if(window.io||window.socket){fw.socketio={io_version:window.io?.version||null,connected:window.socket?.connected||null,id:window.socket?.id||null,nsp:window.socket?.nsp||null,rooms:sanitize(window.socket?.rooms||null)}}
fw.firebase=null;
if(window.firebase||window._firebase_app){try{const apps=window.firebase?.apps||[];fw.firebase={apps:apps.map(a=>({name:a.name,options:{projectId:a.options?.projectId,storageBucket:a.options?.storageBucket,authDomain:a.options?.authDomain}})),user:sanitize(apps[0]?.auth?.currentUser||null,0,2)}}catch(e){fw.firebase='detected'}}
fw.sentry=null;
if(window.Sentry||window.__sentryRewritesTunnelPath__){fw.sentry={dsn:window.Sentry?.getCurrentHub?.().getClient?.().getOptions?.().dsn||window.__sentryRewritesTunnelPath__||null,user:sanitize(window.Sentry?.getCurrentHub?.().getScope?.().getUser?.())||null,tags:sanitize(window.Sentry?.getCurrentHub?.().getScope?.()._tags||null)}}
fw.datadog=window.DD_RUM?{version:window.DD_RUM.version,user:sanitize(window.DD_RUM.getUser?.()),context:sanitize(window.DD_RUM.getRumGlobalContext?.())}:null;

// LaunchDarkly + feature flags
fw.feature_flags={};
if(window.ldClient||window.ld){try{const flags=window.ldClient?.allFlags?.()||window.ld?.allFlags?.();if(flags)fw.feature_flags.launchdarkly=flags}catch(e){}}
['__FLAGS__','__FEATURES__','featureFlags','features','flags','experiments','abTests','variants'].forEach(k=>{if(window[k]&&typeof window[k]==='object')fw.feature_flags[k]=sanitize(window[k],0,3)});
const plan_gate_flags={};
Object.entries(fw.feature_flags).forEach(([src,obj])=>{if(typeof obj==='object'&&obj!==null){Object.entries(obj).forEach(([k,v])=>{if(typeof v==='boolean'&&/premium|pro|enterprise|admin|staff|beta|trial|paid|plus|gold|vip|unlimited|advanced/i.test(k))plan_gate_flags[k]=v})}});
if(Object.keys(plan_gate_flags).length)fw.plan_gate_flags=plan_gate_flags;

// Auth providers
fw.auth_providers={};
if(window.OktaSignIn||window.__okta_internal||$$('[data-se="o-form-input-username"]').length)fw.auth_providers.okta={widget:!!window.OktaSignIn,token_manager:sanitize(window.OktaSignIn?._tokenManager||null,0,2)};
if(window.auth0||window.Auth0Client)fw.auth_providers.auth0={domain:window.auth0?.options?.domain||null,client_id:window.auth0?.options?.client_id||null};
if(window.Clerk||window.__clerk_db_jwt||$$('[data-clerk-component]').length)fw.auth_providers.clerk={user:sanitize(window.Clerk?.user||null,0,3),org:sanitize(window.Clerk?.organization||null,0,2),loaded:!!window.Clerk?.loaded};
if(window.AmazonCognito||$$('[data-amplify-authenticator]').length||window.aws_amplify)fw.auth_providers.cognito={user_pool_id:window.aws_amplify?.Auth?._config?.userPoolId||null,region:window.aws_amplify?.Auth?._config?.region||null};
if(window.Keycloak||$$('[class*="kc-"]').length)fw.auth_providers.keycloak={realm:window.keycloak?.realm||null,token:window.keycloak?.token?.slice(0,30)||null};
if(window.WorkOS)fw.auth_providers.workos='detected';
if(window.supertokens||$$('[data-supertokens]').length)fw.auth_providers.supertokens='detected';
if(window.firebase?.auth||window._firebase_app)fw.auth_providers.firebase_auth=sanitize(window.firebase?.apps?.[0]?.auth?.currentUser||null,0,2);
if($$('[data-nextauth-csrf-token],[name="csrfToken"]').length||window.__NEXTAUTH)fw.auth_providers.next_auth={csrf:$('[data-nextauth-csrf-token]')?.dataset?.nextauthCsrfToken||$('[name="csrfToken"]')?.value||null,session:sanitize(window.__NEXTAUTH||null,0,2)};
if(Object.keys(fw.auth_providers).length===0)fw.auth_providers=null;

// Storage plan/role keys
const storage_plan_keys={};
for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);const v=localStorage.getItem(k)||'';if(/role|plan|tier|subscription|permission|admin|premium/i.test(k)||/^(admin|premium|pro|enterprise|staff|free|trial)$/i.test(v))storage_plan_keys[`localStorage:${k}`]=v.slice(0,80)}
for(let i=0;i<sessionStorage.length;i++){const k=sessionStorage.key(i);const v=sessionStorage.getItem(k)||'';if(/role|plan|tier|subscription|permission|admin|premium/i.test(k)||/^(admin|premium|pro|enterprise|staff|free|trial)$/i.test(v))storage_plan_keys[`sessionStorage:${k}`]=v.slice(0,80)}
if(Object.keys(storage_plan_keys).length)fw.storage_plan_keys=storage_plan_keys;

// â”€â”€ ANALYTICS & TRACKING INVENTORY â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const analytics={};
// Google Tag Manager
if(window.google_tag_manager||window.dataLayer){analytics.gtm={containers:Object.keys(window.google_tag_manager||{}).filter(k=>/^GTM-/.test(k)),datalayer_length:(window.dataLayer||[]).length,datalayer_sample:sanitize((window.dataLayer||[]).slice(-5),0,3)}}
// Google Analytics
if(window.gtag||window.ga){analytics.ga={gtag:typeof window.gtag==='function',measurement_ids:Object.keys(window.google_tag_manager||{}).filter(k=>/^G-/.test(k)),ua_ids:Object.keys(window.google_tag_manager||{}).filter(k=>/^UA-/.test(k)),ga_client_id:window.ga?.getAll?.()[0]?.get?.('clientId')||null}}
// Segment
if(window.analytics?.user){try{analytics.segment={user_id:window.analytics.user().id()||null,anonymous_id:window.analytics.user().anonymousId()||null,traits:sanitize(window.analytics.user().traits(),0,3),write_key:window.analytics._writeKey||null}}catch(e){analytics.segment='detected'}}
// Mixpanel
if(window.mixpanel){analytics.mixpanel={token:window.mixpanel.get_config?.('token')||null,distinct_id:window.mixpanel.get_distinct_id?.(),api_host:window.mixpanel.get_config?.('api_host')||null}}
// PostHog
if(window.posthog){analytics.posthog={distinct_id:window.posthog.get_distinct_id?.(),api_host:window.posthog.config?.api_host||null,token:window.posthog.config?.token||null,feature_flags:sanitize(window.posthog.featureFlags?.getFlags?.()||window.posthog._flags||null)}}
// Hotjar
if(window.hj||window.hjSiteSettings){analytics.hotjar={site_id:window.hjSiteSettings?.site_id||null,version:window.hjSiteSettings?.version||null}}
// Heap
if(window.heap){analytics.heap={user_id:window.heap.userId||null,identity:window.heap.identity||null,app_id:window.heap.appid||null}}
// Microsoft Clarity
if(window.clarity){analytics.clarity={detected:true}}
// Amplitude
if(window.amplitude){analytics.amplitude={version:window.amplitude.getVersion?.()||'detected',device_id:window.amplitude.getDeviceId?.(),user_id:window.amplitude.getUserId?.()}}
// Facebook Pixel
if(window.fbq){analytics.facebook_pixel={pixel_ids:window._fbq?.pixelsByID?Object.keys(window._fbq.pixelsByID):null}}
// LinkedIn Insight
if(window.lintrk){analytics.linkedin_insight={partner_id:window.lintrk?.q?.[0]?.[1]?.pid||null}}
// TikTok Pixel
if(window.ttq){analytics.tiktok_pixel={detected:true}}
// Intercom
if(window.Intercom||window.intercomSettings){analytics.intercom={app_id:window.intercomSettings?.app_id||null,user_id:window.intercomSettings?.user_id||null,email:window.intercomSettings?.email||null,name:window.intercomSettings?.name||null,plan:window.intercomSettings?.plan||null}}
// Zendesk / Freshdesk / Crisp
if(window.zE||window.$zopim){analytics.zendesk='detected'}
if(window.fcWidget||window.FreshworksWidget){analytics.freshdesk='detected'}
if(window.$crisp){analytics.crisp={user_email:window.$crisp.get?.('user:email')||null}}
// HubSpot Tracking
if(window._hsq){analytics.hubspot_tracking={tracked_events:(window._hsq||[]).map(a=>a[0]).filter(Boolean).slice(0,10)}}
// Cookiebot / OneTrust consent
if(window.Cookiebot){analytics.cookiebot={consent:sanitize(window.Cookiebot.consent||null),declined:sanitize(window.Cookiebot.declined||null)}}
if(window.OnetrustActiveGroups||window.OptanonActiveGroups){analytics.onetrust={active_groups:window.OnetrustActiveGroups||window.OptanonActiveGroups}}

// â”€â”€ CSS FRAMEWORK DETECTION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const css_frameworks={};
if(window.bootstrap||$$('[class*="btn btn-"],[class*="col-md-"],[class*="container-fluid"]').length||$$('link[href*="bootstrap"]').length){css_frameworks.bootstrap={version:window.bootstrap?.Tooltip?.VERSION||'detected'}}
if(window.tailwind||$$('link[href*="tailwind"]').length||document.head.innerHTML.includes('tailwind')){css_frameworks.tailwind={config:sanitize(window.tailwind?.config||null,0,2)}}
if(window.Foundation||$$('[data-foundation]').length)css_frameworks.foundation='detected';
if($$('link[href*="bulma"]').length||$$('[class*="is-primary"][class*="is-large"]').length)css_frameworks.bulma='detected';
if($$('link[href*="materialize"]').length||window.M)css_frameworks.materialize='detected';
if($$('link[href*="semantic"]').length||window.$.fn?.dropdown?.settings?.namespace==='dropdown')css_frameworks.semantic_ui='detected';
if($$('[class*="chakra-"]').length)css_frameworks.chakra_ui='detected';
if($$('[class*="MuiBox"],[class*="makeStyles"]').length||window.__MUI_USE_NEXT_TYPOGRAPHY_VARIANTS__)css_frameworks.material_ui='detected';
if($$('[class*="ant-"]').length||window.antd)css_frameworks.ant_design='detected';
if($$('[class*="mantine"]').length)css_frameworks.mantine='detected';
if(window.Shoelace||$$('[class*="sl-"]').length&&$$('sl-button,sl-input').length)css_frameworks.shoelace='detected';
// Inline style heuristic: check for CSS custom properties (design tokens)
const styleSheetCount=document.styleSheets.length;
const hasDesignTokens=(()=>{try{const s=document.styleSheets[0];const r=[...s.cssRules||[]];return r.some(r=>r.cssText?.includes('--color-')||r.cssText?.includes('--font-'))}catch(e){return false}})();
if(styleSheetCount>0)css_frameworks._meta={stylesheet_count:styleSheetCount,design_tokens_likely:hasDesignTokens};

// â”€â”€ WEBPACK CHUNK ANALYSIS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const webpack={};
// Detect webpack runtime and extract chunk map, public path, module IDs
try{
  // webpackChunkName / jsonpFunction / chunkLoadingGlobal
  const wpGlobals=Object.keys(window).filter(k=>/^webpackChunk|^webpackJsonp/.test(k));
  webpack.chunk_globals=wpGlobals;
  if(wpGlobals.length){
    const chunkArr=window[wpGlobals[0]];
    if(Array.isArray(chunkArr)){
      // Each entry: [chunkIds, moduleMap, runtime?]
      const allModuleIds=new Set();
      const allRoutes=new Set();
      const interestingModules=[];
      chunkArr.forEach(chunk=>{
        const moduleMap=chunk[1]||{};
        Object.keys(moduleMap).forEach(id=>allModuleIds.add(id));
        // stringify module functions to hunt routes/endpoints/secrets
        Object.entries(moduleMap).forEach(([id,fn])=>{
          try{
            const src=fn.toString().slice(0,2000);
            // Extract route-like strings
            const routes=src.match(/(?:'|")(\/[a-zA-Z0-9_\-\/]{3,60})(?:'|")/g)||[];
            routes.forEach(r=>allRoutes.add(r.replace(/['"]/g,'')));
            // Flag interesting modules
            if(/password|secret|apiKey|api_key|token|admin|auth|private|internal|debug/i.test(src)){
              interestingModules.push({id,snippet:src.slice(0,300)});
            }
          }catch(e){}
        });
      });
      webpack.total_modules=allModuleIds.size;
      webpack.extracted_routes=[...allRoutes].filter(r=>r.length>3&&!/\.(js|css|png|jpg|svg|woff)$/.test(r)).slice(0,80);
      webpack.interesting_modules=interestingModules.slice(0,10);
    }
  }
  // __webpack_public_path__ / __webpack_require__
  if(window.__webpack_require__){
    webpack.public_path=window.__webpack_require__.p||null;
    const moduleKeys=Object.keys(window.__webpack_require__.m||{});
    webpack.module_count=moduleKeys.length;
    // Hunt module IDs that look like route definitions
    webpack.require_cache_keys=moduleKeys.filter(k=>/route|page|view|screen|api|auth|admin/i.test(k)).slice(0,40);
  }
  // rspack / vite chunk names
  const viteChunk=Object.keys(window).find(k=>k==='__vite_plugin_react_preamble_installed__'||k==='__vitePreloadError');
  if(viteChunk)webpack.vite_detected=true;
}catch(e){webpack.error=e.message}

// â”€â”€ ENDPOINT HARVESTING (deep) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// Combine performance timeline + hooked requests + script mining + webpack routes
const perf_resources=performance.getEntriesByType('resource').map(r=>r.name);
const api_calls=[...new Set(perf_resources.filter(r=>{try{const u=new URL(r,location.origin);return u.hostname===location.hostname&&(r.includes('/api')||r.includes('/graphql')||['fetch','xmlhttprequest'].includes(performance.getEntriesByType('resource').find(p=>p.name===r)?.initiatorType))}catch(e){return false}}).map(r=>r.split('?')[0]))];

const endpoint_harvest={};
// All unique API endpoints seen across all sources
const allEps=new Set([
  ...api_calls,
  ...window._rRequests.map(r=>r.url).filter(Boolean),
  ...(webpack.extracted_routes||[]).filter(r=>/api|auth|user|account|admin|internal|v[0-9]/.test(r))
]);
endpoint_harvest.all_seen=[...allEps].slice(0,100);

// Categorise by sensitivity
endpoint_harvest.auth_endpoints=[...allEps].filter(u=>/login|logout|signin|signout|auth|oauth|token|refresh|revoke|password|reset|verify|mfa|otp|sso|saml/i.test(u)).slice(0,30);
endpoint_harvest.admin_endpoints=[...allEps].filter(u=>/admin|staff|internal|superuser|backoffice|manage|impersonat/i.test(u)).slice(0,20);
endpoint_harvest.user_data_endpoints=[...allEps].filter(u=>/user|account|profile|customer|member|order|invoice|subscription|billing|payment/i.test(u)).slice(0,30);
endpoint_harvest.file_endpoints=[...allEps].filter(u=>/upload|download|export|import|file|attachment|media|asset|blob|s3|storage/i.test(u)).slice(0,20);
endpoint_harvest.debug_endpoints=[...allEps].filter(u=>/debug|test|dev|staging|health|ping|status|version|info|metrics|trace|actuator|swagger|openapi|redoc|graphiql|playground/i.test(u)).slice(0,20);

// Probe a sample of discovered endpoints for HTTP method support + status
endpoint_harvest.probe_results=await safe(async()=>{
  const toProbe=[...new Set([
    ...endpoint_harvest.auth_endpoints,
    ...endpoint_harvest.admin_endpoints,
    ...endpoint_harvest.debug_endpoints,
    '/api/users/me','/api/v1/me','/api/v2/me','/api/user',
    '/api/admin','/api/v1/admin','/api/health','/api/status',
    '/api/v1/users','/api/v2/users','/api/v1/accounts',
    '/api/swagger.json','/api/openapi.json','/swagger.json','/openapi.json',
    '/api/graphql','/graphql','/v1/graphql',
    '/.env','/.env.local','/.env.production','/config.json','/settings.json',
    '/api/debug','/api/test','/actuator/health','/actuator/env','/actuator/mappings'
  ].filter(u=>u.startsWith('/'))).slice(0,25)];
  const results={};
  await Promise.allSettled(toProbe.map(async ep=>{
    try{
      const r=await Promise.race([fetch(location.origin+ep,{credentials:'include',method:'GET'}),new Promise((_,rj)=>setTimeout(()=>rj(new Error('TO')),2000))]);
      const ct=r.headers.get('content-type')||'';
      let body=null;
      if(r.ok&&ct.includes('json')){try{body=sanitize(await r.json(),0,2)}catch(e){}}
      else if(r.ok&&r.status!==204){try{body=(await r.text()).slice(0,120)}catch(e){}}
      if(r.status!==404)results[ep]={status:r.status,ct:ct.split(';')[0],body};
    }catch(e){}
  }));
  return results;
});

// â”€â”€ GLOBAL WINDOW KEY MINING â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const WIN_IGNORE=new Set(['window','self','top','parent','frames','globalThis','document','location','history','navigator','screen','performance','crypto','indexedDB','caches','console','alert','confirm','prompt','open','close','focus','blur','print','fetch','XMLHttpRequest','WebSocket','EventSource','Worker','SharedWorker','ServiceWorker','Notification','requestAnimationFrame','cancelAnimationFrame','requestIdleCallback','cancelIdleCallback','setTimeout','setInterval','clearTimeout','clearInterval','queueMicrotask','reportError','structuredClone','btoa','atob','encodeURI','encodeURIComponent','decodeURI','decodeURIComponent','escape','unescape','isFinite','isNaN','parseFloat','parseInt','JSON','Math','Date','Array','Object','String','Number','Boolean','Symbol','BigInt','RegExp','Error','Map','Set','WeakMap','WeakSet','WeakRef','Promise','Proxy','Reflect','Atomics','DataView','ArrayBuffer','SharedArrayBuffer','Int8Array','Uint8Array','Uint8ClampedArray','Int16Array','Uint16Array','Int32Array','Uint32Array','Float32Array','Float64Array','BigInt64Array','BigUint64Array','TextEncoder','TextDecoder','URL','URLSearchParams','Headers','Request','Response','FormData','Blob','File','FileReader','FileList','Event','EventTarget','AbortController','AbortSignal','MutationObserver','ResizeObserver','IntersectionObserver','PerformanceObserver','CustomEvent','MessageChannel','MessagePort','BroadcastChannel','ReadableStream','WritableStream','TransformStream','ByteLengthQueuingStrategy','CountQueuingStrategy','CompressionStream','DecompressionStream','HTMLElement','Element','Node','NodeList','DocumentFragment','ShadowRoot','HTMLDocument','CSSStyleDeclaration','DOMParser','XMLSerializer','XPathEvaluator','Range','Selection','TreeWalker','NodeFilter','MutationRecord','Image','Audio','Video','Canvas','Path2D','CanvasRenderingContext2D','WebGLRenderingContext','WebGL2RenderingContext','ImageBitmap','ImageData','OffscreenCanvas','SVGElement','localStorage','sessionStorage','opener','frameElement','length','name','status','devicePixelRatio','scrollX','scrollY','pageXOffset','pageYOffset','innerWidth','innerHeight','outerWidth','outerHeight','screenX','screenY','screenLeft','screenTop','scrollbars','menubar','toolbar','locationbar','personalbar','statusbar','moveTo','moveBy','resizeTo','resizeBy','scroll','scrollTo','scrollBy','getComputedStyle','getDefaultComputedStyle','matchMedia','webkitMatchMedia','createImageBitmap','createObjectURL','revokeObjectURL','postMessage','captureEvents','releaseEvents','routeEvent','handleEvent','back','forward','find','stop','webkitConvertPointFromNodeToPage','webkitConvertPointFromPageToNode','webkitRequestAnimationFrame','webkitCancelAnimationFrame','webkitRequestFileSystem','webkitResolveLocalFileSystemURL','openDatabase','showModalDialog','showModelessDialog','webkitStorageInfo','applicationCache','onabort','onauxclick','onbeforeinput','onbeforeunload','onblur','oncancel','oncanplay','oncanplaythrough','onchange','onclick','onclose','oncontextlost','oncontextmenu','oncontextrestored','oncopy','oncuechange','oncut','ondblclick','ondrag','ondragend','ondragenter','ondragleave','ondragover','ondragstart','ondrop','ondurationchange','onemptied','onended','onerror','onfocus','onformdata','ongotpointercapture','oninput','oninvalid','onkeydown','onkeypress','onkeyup','onload','onloadeddata','onloadedmetadata','onloadstart','onlostpointercapture','onmousedown','onmouseenter','onmouseleave','onmousemove','onmouseout','onmouseover','onmouseup','onpaste','onpause','onplay','onplaying','onpointercancel','onpointerdown','onpointerenter','onpointerleave','onpointermove','onpointerout','onpointerover','onpointerrawupdate','onpointerup','onprogress','onratechange','onreset','onresize','onscroll','onsecuritypolicyviolation','onseeked','onseeking','onselect','onselectionchange','onselectstart','onslotchange','onstalled','onstorage','onsubmit','onsuspend','ontimeupdate','ontoggle','ontransitioncancel','ontransitionend','ontransitionrun','ontransitionstart','onunhandledrejection','onunload','onvolumechange','onwaiting','onwebkitanimationend','onwebkitanimationiteration','onwebkitanimationstart','onwebkittransitionend','onwheel','NaN','Infinity','undefined','eval','Function','isSecureContext','origin','crossOriginIsolated','trustedTypes','cookieStore','launchQueue','getScreenDetails','queryLocalFonts','showOpenFilePicker','showSaveFilePicker','showDirectoryPicker','navigation','scheduler','fence','external','chrome','CookieStore','CookieChangeEvent','CookieStoreManager','Lock','LockManager','PaymentRequest','PaymentResponse','PaymentMethodChangeEvent','PaymentRequestUpdateEvent','Worklet','AudioWorklet','PaintWorklet','LayoutWorklet','AnimationWorklet','CSS','FontFace','FontFaceSet','FontFaceSetLoadEvent','ClipboardItem','Clipboard','Keyboard','KeyboardLayoutMap','NavigatorManagedData','NavigatorUAData','NavigationHistoryEntry','NavigateEvent','NavigationTransition','NavigationDestination','Navigation','Sanitizer']);
const INTERESTING_KEY_PATTERNS=/user|account|auth|token|session|customer|profile|cart|order|checkout|admin|config|settings|env|api|secret|key|flag|feature|experiment|ab|variant|role|permission|acl|plan|tier|subscription|limit|quota|debug|dev|test|staging|prod|release|version|build|deploy|commit|hash|id|uid|uuid|nonce|csrf|xsrf|tenant|org|team|workspace|store|state|data|payload|meta|schema|router|route|page|app|init|boot|seed|hydrat|server|client|mobile|device|locale|country|currency|price|product|inventory|stock/i;
const globalKeys={};
try{
  Object.getOwnPropertyNames(window).forEach(k=>{
    if(WIN_IGNORE.has(k)||k.startsWith('_r')||(/^[A-Z_]+$/.test(k)&&k.length>15))return;
    try{const v=window[k];const t=typeof v;if(t==='undefined')return;if(t==='function'&&!INTERESTING_KEY_PATTERNS.test(k))return;if(t==='number'&&!INTERESTING_KEY_PATTERNS.test(k))return;globalKeys[k]=sanitize(v,0,3)}catch(e){}
  });
}catch(e){}

// â”€â”€ AUTH & TOKENS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const cookies=document.cookie.split(';').map(c=>{const[n,...v]=c.trim().split('=');return{name:n,val:(v.join('=')||'').slice(0,60)}}).filter(c=>c.name);
const jwts=new Set();
const jwtRe=/eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]*/g;
[...Object.values(localStorage),...Object.values(sessionStorage)].forEach(v=>{if(typeof v==='string'){const m=v.match(jwtRe);if(m)m.forEach(j=>jwts.add(j))}});
document.cookie.split(';').forEach(c=>{const m=c.match(jwtRe);if(m)m.forEach(j=>jwts.add(j))});
$$('meta,script[type="application/json"]').forEach(el=>{const txt=el.content||el.textContent;if(txt){const m=txt.match(jwtRe);if(m)m.forEach(j=>jwts.add(j))}});
const auth={
  cookies_total:cookies.length,
  auth_cookies:cookies.filter(c=>/sess|token|auth|jwt|sid|user|uid|remember|bearer|access|refresh|identity|csrftoken|xsrf/i.test(c.name)),
  cookie_security_notes:{
    note:'HttpOnly cookies are invisible to JS. Auth cookies visible here may be missing HttpOnly.',
    visible_auth_names:cookies.filter(c=>/sess|token|auth|jwt|sid/i.test(c.name)).map(c=>c.name),
    samesite_check:'Cannot read SameSite/Secure flags via JS â€” check Set-Cookie response headers manually'
  },
  jwt_decoded:[...jwts].slice(0,10).map(j=>{const claims=decJwt(j);return claims?{raw:j.slice(0,40)+'...',claims,expiry:jwtExpDelta(claims)}:null}).filter(Boolean),
  csrf_meta:$('meta[name*="csrf"],meta[name*="token"],meta[name="csrf-token"],meta[name="_token"]')?.content||null,
  bearer_in_dom:(()=>{const m=document.documentElement.innerHTML.match(/Bearer\s+([a-zA-Z0-9._-]{20,})/);return m?m[1].slice(0,40)+'...':null})(),
  window_opener_risk:{opener_exists:window.opener!==null,sensitive_page:/account|checkout|dashboard|admin|profile|settings|payment/i.test(location.pathname),note:window.opener?'RISK: window.opener is set â€” tab hijack possible if opener is cross-origin and no rel=noopener':null},
  openid_config:await safe(async()=>{const r=await get('/.well-known/openid-configuration');return r.ok?await r.json():`HTTP:${r.status}`}),
  oauth2_authorize:await safe(async()=>{const r=await get('/oauth/authorize',1500);return r.status<500?`HTTP:${r.status}`:null}),
};

// â”€â”€ POSTMESSAGE ANALYSIS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const inline_scripts=$$('script:not([src])').map(s=>s.textContent).join('\n');
const postmessage={
  handlers_detected:!!(window.onmessage||(inline_scripts.includes('addEventListener')&&inline_scripts.includes("'message'"))||(inline_scripts.includes('addEventListener')&&inline_scripts.includes('"message"'))),
  origin_check_present:/e\.origin|event\.origin|msg\.origin|origin\s*===|origin\s*!==|origin\s*==/i.test(inline_scripts),
  no_origin_check_risk:!(/e\.origin|event\.origin|origin\s*===|origin\s*!==/.test(inline_scripts))&&(inline_scripts.includes("'message'")||inline_scripts.includes('"message"')),
  postmessage_calls_in_scripts:(inline_scripts.match(/\.postMessage\s*\(/g)||[]).length,
  received_messages:window._rPostMessages?.slice(0,10)||[],
  targetOrigin_wildcards:(inline_scripts.match(/postMessage\([^)]*['"]\*['"]/g)||[]).slice(0,5),
};

// â”€â”€ STORAGE DEEP SCAN â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const scanStorage=s=>{const o={};for(let i=0;i<s.length;i++){const k=s.key(i);const v=(s.getItem(k)||'').slice(0,200);o[k]=v.startsWith('eyJ')?{jwt:decJwt(v),expiry:jwtExpDelta(decJwt(v))}:v}return o};
const storage={
  local:scanStorage(localStorage),
  session:scanStorage(sessionStorage),
  indexed_db_names:await safe(async()=>{if(!indexedDB.databases)return'API_N/A';const dbs=await indexedDB.databases();return dbs.map(d=>d.name)}),
  cache_storage_keys:await safe(async()=>{if(!caches)return null;return await caches.keys()}),
  service_workers:await safe(async()=>{if(!navigator.serviceWorker)return null;const r=await navigator.serviceWorker.getRegistrations();return r.map(sw=>({scope:sw.scope,state:sw.active?.state||null,scriptURL:sw.active?.scriptURL||null}))}),
};

// â”€â”€ SECURITY HEADERS & RECON FILES â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const security={
  csp_meta:$('meta[http-equiv="Content-Security-Policy"]')?.content||null,
  referrer_policy:$('meta[name="referrer"]')?.content||null,
  document_domain:document.domain||null,
  document_domain_risk:document.domain&&document.domain!==location.hostname?`RISK: document.domain relaxed to ${document.domain}`:null,
  robots:await safe(async()=>{const r=await get('/robots.txt');return r.ok?(await r.text()).split('\n').filter(l=>/Disallow|Allow|Sitemap/i.test(l)).slice(0,15).join('\n'):`HTTP:${r.status}`}),
  sitemap_xml:await safe(async()=>{const r=await get('/sitemap.xml');return r.ok?'found':`HTTP:${r.status}`}),
  security_txt:await safe(async()=>{const r=await get('/.well-known/security.txt');return r.ok?(await r.text()).slice(0,300):`HTTP:${r.status}`}),
  cors_probe:await safe(async()=>{
    const results={};
    await Promise.allSettled(['/api','/api/v1','/graphql','/'].map(async p=>{
      try{const r=await fetch(location.origin+p,{method:'OPTIONS',headers:{'Origin':'https://evil.example.com','Access-Control-Request-Method':'GET'}});const acao=r.headers.get('access-control-allow-origin');const acac=r.headers.get('access-control-allow-credentials');if(acao)results[p]={allow_origin:acao,allow_credentials:acac,risk:acao==='*'?'WILDCARD':(acao==='https://evil.example.com'?'REFLECTS_ORIGIN':null)}}catch(e){}
    }));
    return results;
  }),
};
try{
  const hr=await get(location.href,2500);
  const hs={};
  ['content-security-policy','x-frame-options','x-content-type-options','strict-transport-security','permissions-policy','x-xss-protection','access-control-allow-origin','x-powered-by','server','x-aspnet-version','x-aspnetmvc-version','x-generator','x-drupal-cache','x-wp-nonce','cross-origin-opener-policy','cross-origin-embedder-policy','cross-origin-resource-policy','x-content-security-policy','nel','report-to','x-robots-tag','x-ratelimit-limit','x-ratelimit-remaining','retry-after'].forEach(h=>{const v=hr.headers.get(h);if(v)hs[h]=v});
  security.response_headers=hs;
  const missing=[];
  if(!hs['content-security-policy'])missing.push('CSP');
  if(!hs['x-frame-options']&&!hs['content-security-policy']?.includes('frame-ancestors'))missing.push('X-Frame-Options (clickjacking risk)');
  if(!hs['x-content-type-options'])missing.push('X-Content-Type-Options');
  if(!hs['strict-transport-security'])missing.push('HSTS');
  if(!hs['permissions-policy'])missing.push('Permissions-Policy');
  if(!hs['cross-origin-opener-policy'])missing.push('COOP');
  if(missing.length)security.missing_headers=missing;
  // CDN / WAF fingerprinting from response headers
  const cdn_waf={};
  const srv=hs['server']||'';const via=hr.headers.get('via')||'';
  if(hr.headers.get('cf-ray'))cdn_waf.cloudflare={ray:hr.headers.get('cf-ray'),cache:hr.headers.get('cf-cache-status')||null,country:hr.headers.get('cf-ipcountry')||null};
  if(/fastly/i.test(via)||hr.headers.get('x-fastly-request-id'))cdn_waf.fastly={request_id:hr.headers.get('x-fastly-request-id')?.slice(0,20)||null};
  if(/akamai/i.test(via)||hr.headers.get('x-check-cacheable')||hr.headers.get('x-akamai-transformed'))cdn_waf.akamai='detected';
  if(/cloudfront/i.test(via)||hr.headers.get('x-amz-cf-id'))cdn_waf.cloudfront={id:hr.headers.get('x-amz-cf-id')?.slice(0,30)||null};
  if(/sucuri/i.test(srv)||hr.headers.get('x-sucuri-id'))cdn_waf.sucuri={id:hr.headers.get('x-sucuri-id')||null};
  if(/imperva|incapsula/i.test(srv)||hr.headers.get('x-iinfo'))cdn_waf.imperva='detected';
  if(hr.headers.get('x-vercel-id')||hr.headers.get('x-vercel-cache'))cdn_waf.vercel={id:hr.headers.get('x-vercel-id')||null,cache:hr.headers.get('x-vercel-cache')||null};
  if(/netlify/i.test(srv)||hr.headers.get('x-nf-request-id'))cdn_waf.netlify={request_id:hr.headers.get('x-nf-request-id')||null};
  if(hr.headers.get('x-datadome-cid'))cdn_waf.datadome='detected';
  if(hr.headers.get('x-kong-upstream-latency')||hr.headers.get('x-kong-proxy-latency'))cdn_waf.kong={upstream_ms:hr.headers.get('x-kong-upstream-latency'),proxy_ms:hr.headers.get('x-kong-proxy-latency')};
  if(Object.keys(cdn_waf).length)security.cdn_waf=cdn_waf;
}catch(e){}
// Bot / CAPTCHA protection surface
security.bot_protection={
  recaptcha:!!(window.grecaptcha||$$('[data-sitekey]').filter(e=>!e.dataset.hcaptcha).length),
  recaptcha_keys:$$('[data-sitekey]').filter(e=>!e.dataset.hcaptcha).map(e=>e.dataset.sitekey).slice(0,3),
  hcaptcha:!!(window.hcaptcha||$$('[data-hcaptcha-sitekey]').length),
  turnstile:!!(window.turnstile||$$('[data-sitekey]').some(e=>e.className?.includes('cf-turnstile'))),
  arkose:!!(window.ArkoseEnforcement||$$('[data-px-hostid]').length),
  friendly_captcha:!!$$('[data-puzzle]').length,
  perimeterx:!!(window._pxAppId||window._px),
  shape_defense:!!(window.__utmz||window._CSIP),
};
// Expanded .well-known discovery
security.well_known=await safe(async()=>{
  const paths=['/.well-known/openid-configuration','/.well-known/oauth-authorization-server','/.well-known/change-password','/.well-known/webauthn','/.well-known/apple-app-site-association','/.well-known/assetlinks.json','/.well-known/jwks.json','/.well-known/did.json','/.well-known/mta-sts.txt'];
  const results={};
  await Promise.allSettled(paths.map(async p=>{
    try{const r=await Promise.race([fetch(location.origin+p,{credentials:'include'}),new Promise((_,rj)=>setTimeout(()=>rj(new Error('TO')),1500))]);
    if(r.status!==404){try{const j=await r.clone().json();results[p]={status:r.status,data:sanitize(j,0,3)}}catch(e){results[p]={status:r.status}}}}catch(e){}
  }));
  return results;
});
const all_page_text=document.documentElement.innerHTML+$$('script[src],link[href],img[src],iframe[src]').map(e=>e.src||e.href||'').join(' ');
const hostname_re=/https?:\/\/([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}/g;
const found_hosts=new Set((all_page_text.match(hostname_re)||[]).map(u=>{try{return new URL(u).hostname}catch(e){return null}}).filter(Boolean));
security.hostname_recon={all_referenced:[...found_hosts].slice(0,50),internal_or_staging_hints:[...found_hosts].filter(h=>/staging|stage|dev\.|internal|admin\.|api\.|backend|preprod|uat|sandbox|test\.|corp\.|intranet/i.test(h))};
security.link_hints=$$('link[rel="preconnect"],link[rel="prefetch"],link[rel="dns-prefetch"],link[rel="preload"]').map(l=>({rel:l.rel,href:l.href,as:l.as||null})).filter(l=>/^https?/.test(l.href)).slice(0,20);

// â”€â”€ DOM SECRETS & HIDDEN DATA â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const pageHTML=document.documentElement.innerHTML;
const dom_secrets={
  hidden_inputs:$$('input[type="hidden"]').map(e=>({name:e.name,val:e.value})).filter(e=>/\d{3,}|uuid|id|token|key|hash|nonce/i.test(e.name+e.value)).slice(0,50),
  data_id_attrs:$$('[data-user-id],[data-account-id],[data-customer-id],[data-org-id],[data-tenant-id],[data-entity-id],[data-record-id],[data-resource-id]').map(e=>({tag:e.tagName,attrs:Object.fromEntries([...e.attributes].filter(a=>a.name.startsWith('data-')).map(a=>[a.name,a.value]))})).slice(0,30),
  json_blobs:$$('script[type="application/json"],script[type="application/ld+json"],[data-page],[data-props],[data-hydration],[id$="-json"],[id$="-data"]').map(el=>{try{return{id:el.id||el.type,data:JSON.parse(el.textContent)}}catch(e){return null}}).filter(Boolean).map(x=>({id:x.id,keys:Object.keys(x.data||{}),data:sanitize(x.data,0,4)})).slice(0,20),
  price_elements:$$('[data-price],[data-compare-price],[data-original-price],[data-sale-price]').map(e=>Object.fromEntries([...e.attributes].filter(a=>/price/i.test(a.name)).map(a=>[a.name,a.value]))).slice(0,20),
  user_id_in_page:(()=>{const m=pageHTML.match(/(?:userId|user_id|customerId|customer_id|accountId|account_id)['":\s]+([0-9a-f-]{4,36})/i);return m?m[1]:null})(),
  email_in_page:(()=>{const m=pageHTML.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);return m?m[0]:null})(),
};

// â”€â”€ API KEY & SECRET LEAKS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const leaks={
  keys_in_dom:(()=>{const t={};const patterns={stripe_pk:/pk_(test|live)_[a-zA-Z0-9]{20,}/,stripe_sk:/sk_(test|live)_[a-zA-Z0-9]{20,}/,stripe_rk:/rk_(test|live)_[a-zA-Z0-9]{20,}/,google_maps:/AIza[0-9A-Za-z-_]{35}/,google_oauth:/[0-9]+-[a-zA-Z0-9_]{32}\.apps\.googleusercontent\.com/,sendgrid:/SG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{22,}/,aws_key:/AKIA[0-9A-Z]{16}/,aws_secret:/[0-9a-zA-Z/+]{40}(?=[^0-9a-zA-Z/+])/,twilio_account:/AC[0-9a-fA-F]{32}/,twilio_key:/SK[0-9a-fA-F]{32}/,firebase:/AIzaSy[0-9A-Za-z-_]{33}/,mailchimp:/[0-9a-f]{32}-us[0-9]{1,2}/,square:/sq0[a-z]{3}-[0-9A-Za-z_-]{22,}/,mapbox:/pk\.eyJ1[a-zA-Z0-9._-]+/,github_pat:/ghp_[a-zA-Z0-9]{36}/,github_oauth:/gho_[a-zA-Z0-9]{36}/,github_app:/ghs_[a-zA-Z0-9]{36}/,slack_token:/xox[baprs]-[0-9]+-[a-zA-Z0-9-]{10,}/,anthropic:/sk-ant-api[0-9]+-[a-zA-Z0-9_-]{80,}/,openai:/sk-proj-[a-zA-Z0-9_-]{40,}/,huggingface:/hf_[a-zA-Z0-9]{34,}/,planetscale:/pscale_tkn_[a-zA-Z0-9_-]{40,}/,resend:/re_[a-zA-Z0-9_-]{30,}/,jwt_secret:/(?:jwt|secret|signing)[_-]?(?:secret|key)[^a-zA-Z0-9]{1,3}[a-zA-Z0-9_-]{16,}/i};Object.entries(patterns).forEach(([n,re])=>{const m=pageHTML.match(re);if(m)t[n]=m[0].slice(0,60)+"..."});return t})(),
  source_maps:await safe(async()=>{const scripts=$$('script[src]').map(s=>s.src).filter(s=>s.includes(location.hostname)).slice(0,8);const maps=[];for(const u of scripts){try{const t=await get(u).then(r=>r.text());if(/\/\/# sourceMappingURL=/.test(t))maps.push({script:u.split('/').pop(),mapUrl:t.match(/\/\/# sourceMappingURL=(.+)/)?.[1]})}catch(e){}}return maps}),
  hidden_endpoints:await safe(async()=>{const scripts=$$('script[src]').map(s=>s.src).filter(s=>s.includes(location.hostname)).slice(0,6);const eps=new Set();for(const u of scripts){try{const t=await get(u).then(r=>r.text());const m=t.match(/(?:'|")(\/(?:api|v[0-9]+|graphql|admin|internal|auth|oauth|verify|reset|export|import|upload|download|webhook|callback|token|refresh|revoke|introspect|userinfo|\.well-known)[^'"]{0,80})(?:'|")/gi);if(m)m.forEach(ep=>eps.add(ep.replace(/['"]/g,'')))}catch(e){}}return[...eps].slice(0,80)}),
  env_vars_in_page:(()=>{const m=pageHTML.match(/(?:NEXT_PUBLIC_|REACT_APP_|VUE_APP_|NUXT_PUBLIC_)[A-Z_0-9]+/g);return m?[...new Set(m)]:null})(),
  internal_ips:(()=>{const m=pageHTML.match(/\b(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+|localhost(?::\d+)?)\b/g);return m?[...new Set(m)].slice(0,10):null})(),
  stack_traces_in_page:(()=>{const m=pageHTML.match(/at\s+\w+\s+\([^)]+\.js:\d+:\d+\)/g);return m?m.slice(0,5):null})(),
  prototype_pollution:{
    merge_fns_in_scripts:(()=>{const txt=inline_scripts;const hits=[];['merge(','extend(','deepMerge(','deepExtend(','assign(','defaults(','_.merge(','$.extend('].forEach(fn=>{if(txt.includes(fn))hits.push(fn)});return hits})(),
    proto_in_requests:window._rRequests.filter(r=>{const s=JSON.stringify(r.b||'');return s.includes('__proto__')||s.includes('constructor')}).map(r=>r.url).slice(0,5),
    lodash_detected:!!(window._||window.lodash),
  },
  xss_surface:{
    document_write_in_scripts:(inline_scripts.match(/document\.write\s*\(/g)||[]).length,
    eval_in_scripts:(inline_scripts.match(/\beval\s*\(/g)||[]).length,
    innerHTML_assignments:(inline_scripts.match(/\.innerHTML\s*=/g)||[]).length,
    unsafe_url_patterns:(inline_scripts.match(/location\.hash|location\.search|document\.referrer|document\.URL/g)||[]).length,
  },
};

// â”€â”€ IDOR & OBJECT REFERENCE SIGNALS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const idor={
  numeric_ids_in_urls:perf_resources.map(u=>u.match(/\/(users?|accounts?|orders?|invoices?|files?|documents?|profiles?|customers?|members?|patients?|employees?|tickets?|issues?|projects?)\/(\d{1,15})/i)).filter(Boolean).map(m=>m[0]).slice(0,30),
  uuids_in_urls:perf_resources.map(u=>u.match(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)).filter(Boolean).map(m=>m[0]).slice(0,30),
  sequential_id_check:(()=>{const ids=perf_resources.map(u=>u.match(/\/(\d{4,10})(?:\/|$|\?)/)).filter(Boolean).map(m=>+m[1]);if(ids.length<2)return null;const sorted=ids.sort((a,b)=>a-b);const diff=sorted[sorted.length-1]-sorted[0];return{ids:sorted.slice(0,10),range:diff,likely_sequential:diff<500&&ids.length>2}})(),
  ids_in_requests:window._rRequests.map(r=>({url:r.url,ids:(r.url||'').match(/\/(\d{4,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi)||[]})).filter(r=>r.ids.length).slice(0,20),
  mass_assignment_risk:$$('form').map(f=>({action:f.action,method:f.method,fields:$$ctx('input,select,textarea',f).map(i=>({name:i.name,type:i.type,value:i.type==='hidden'?i.value:undefined})).filter(i=>i.name)})).slice(0,10),
  // ID increment probe: take first observed numeric ID and test Â±1 on same endpoint
  id_probe:await safe(async()=>{
    const sample=perf_resources.map(u=>u.match(/^(https?:\/\/[^?#]+\/)(\d{4,10})(\/[^?#]*)?(\?.*)?$/)).filter(Boolean).map(m=>({base:m[1],id:+m[2],suffix:m[3]||'',full:m[0]}));
    if(!sample.length)return null;
    const{base,id,suffix}=sample[0];
    const probes=[id-1,id+1].filter(x=>x>0);
    const results={current_id:id,probed:{}};
    await Promise.allSettled(probes.map(async pid=>{
      try{const r=await Promise.race([fetch(`${base}${pid}${suffix}`,{credentials:'include'}),new Promise((_,rj)=>setTimeout(()=>rj(new Error('TO')),2000))]);results.probed[pid]=r.status}catch(e){}
    }));
    return results;
  }),
};

// â”€â”€ BUSINESS LOGIC PROBES â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const biz={
  price_manipulation_targets:$$('[data-price],[data-total],[data-amount],[data-cost],[data-subtotal]').map(e=>({tag:e.tagName,id:e.id,class:e.className.split(' ')[0],attrs:Object.fromEntries([...e.attributes].filter(a=>/price|total|amount|cost/i.test(a.name)).map(a=>[a.name,a.value]))})).slice(0,20),
  quantity_inputs:$$('input[name*="qty"],input[name*="quantity"],input[name*="count"],input[name*="amount"],[data-qty],[data-quantity]').map(e=>({name:e.name||e.id,min:e.min||null,max:e.max||null,value:e.value,type:e.type,client_only_validation:(!e.min&&!e.max)?'no_bounds_set':null})).slice(0,15),
  negative_input_risk:$$('input[type="number"]').map(e=>({name:e.name,min:e.min,has_min_attr:e.hasAttribute('min'),note:!e.hasAttribute('min')?'NO_MIN: negative values may be accepted client-side':null})).filter(e=>e.note).slice(0,10),
  coupon_discount_fields:$$('input[name*="coupon"],input[name*="promo"],input[name*="discount"],input[name*="code"],input[placeholder*="coupon" i],input[placeholder*="promo" i]').map(e=>({name:e.name,id:e.id,placeholder:e.placeholder})).slice(0,10),
  role_gates:$$('[class*="admin"],[class*="premium"],[class*="pro-"],[class*="enterprise"],[class*="staff"],[class*="superuser"],[data-role],[data-tier],[data-plan]').map(e=>({tag:e.tagName,id:e.id,cls:e.className,role:e.dataset.role||e.dataset.tier||e.dataset.plan||null,visible:e.offsetParent!==null})).slice(0,20),
  paywall_gates:$$('[class*="paywall"],[class*="gated"],[class*="locked"],[class*="blur"],[data-locked],[data-paywall]').map(e=>({cls:e.className.split(' ').filter(c=>/paywall|gate|lock|blur/i.test(c)).join(' '),visible:e.offsetParent!==null})).slice(0,10),
  rate_limit_indicators:window._rRequests.filter(r=>/retry|ratelimit|limit|throttle/i.test(JSON.stringify(r))).slice(0,5),
  form_validation_bypass:$$('form').map(f=>({action:f.action,has_novalidate:f.hasAttribute('novalidate'),required_fields:$$ctx('[required]',f).map(i=>i.name).filter(Boolean),pattern_fields:$$ctx('[pattern]',f).map(i=>({name:i.name,pattern:i.pattern}))})).filter(f=>f.required_fields.length||f.pattern_fields.length).slice(0,10),
  file_upload_inputs:$$('input[type="file"]').map(e=>({name:e.name,accept:e.accept||'ANY â€” no type restriction',multiple:e.multiple})).slice(0,10),
  export_endpoints:perf_resources.filter(u=>/export|download|csv|xlsx|pdf|report/i.test(u)).slice(0,15),
  // Multi-step / workflow state: detect step indicators for order/flow manipulation
  workflow_steps:(()=>{
    const stepEls=$$('[data-step],[data-stage],[data-wizard-step],[class*="step-"],[class*="-step"],[id*="step"]').map(e=>({tag:e.tagName,id:e.id,cls:e.className.split(' ').filter(c=>/step|stage|wizard/i.test(c)).join(' '),step:e.dataset.step||e.dataset.stage||null,visible:e.offsetParent!==null}));
    return stepEls.slice(0,15);
  })(),
  // Race condition signals: concurrent requests to same write endpoint
  race_condition_signals:(()=>{
    const writes=window._rRequests.filter(r=>/POST|PUT|PATCH|DELETE/i.test(r.m));
    const urlCounts={};
    writes.forEach(r=>{urlCounts[r.url]=(urlCounts[r.url]||0)+1});
    return Object.entries(urlCounts).filter(([,c])=>c>1).map(([url,count])=>({url,count,risk:'Multiple writes to same endpoint â€” potential race condition target'})).slice(0,10);
  })(),
  // OTP / MFA inputs â€” lockout and bypass surface
  otp_mfa_inputs:$$('input[name*="otp"],input[name*="mfa"],input[name*="code"],input[name*="pin"],input[autocomplete="one-time-code"],input[inputmode="numeric"][maxlength]').map(e=>({name:e.name,maxlength:e.maxLength,autocomplete:e.autocomplete,id:e.id})).slice(0,10),
  // Referral / promo code stacking â€” check if multiple can be applied
  referral_fields:$$('input[name*="referral"],input[name*="affiliate"],input[name*="ref"],input[name*="invite"]').map(e=>({name:e.name,id:e.id})).slice(0,10),
};

// â”€â”€ TIMER & LOCKOUT ANALYSIS â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const timers={
  registered:window._rTimers?.slice(0,30)||[],
  // Identify countdown timers in DOM (OTP expiry, cooldown, rate-limit UI)
  countdown_elements:$$('[class*="countdown"],[class*="timer"],[class*="cooldown"],[id*="countdown"],[id*="timer"],[data-countdown],[data-timer]').map(e=>({tag:e.tagName,id:e.id,cls:e.className.split(' ')[0],text:e.textContent?.trim().slice(0,40)||null})).slice(0,15),
  // Long timeouts (>5s) â€” possible lockout/expiry timers manipulable via clearTimeout
  long_timeouts:window._rTimers?.filter(t=>t.type==='timeout'&&t.ms>=5000).map(t=>({ms:t.ms,id:t.id,hint:t.stack,note:`clearTimeout(${t.id}) may cancel this timer`})).slice(0,15)||[],
  long_intervals:window._rTimers?.filter(t=>t.type==='interval'&&t.ms>=2000).map(t=>({ms:t.ms,id:t.id,hint:t.stack,note:`clearInterval(${t.id}) to stop this interval`})).slice(0,10)||[],
  note:'Timer IDs above can be cancelled in console via clearTimeout(id)/clearInterval(id) to bypass lockouts or extend sessions',
};

// â”€â”€ DISABLED ELEMENT & BUTTON ENABLING â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const ui_controls={
  // All disabled interactive elements â€” candidate for JS re-enabling
  disabled_elements:$$('button[disabled],input[disabled],select[disabled],textarea[disabled],[aria-disabled="true"]').map(e=>({tag:e.tagName,id:e.id,name:e.name||null,type:e.type||null,text:e.textContent?.trim().slice(0,60)||null,cls:e.className.split(' ')[0],value:e.value?.slice(0,40)||null,note:`document.querySelector('#${e.id||e.name||e.className.split(' ')[0]}').removeAttribute('disabled')`})).slice(0,30),
  // Read-only inputs that may be editable via JS
  readonly_inputs:$$('input[readonly],textarea[readonly]').map(e=>({name:e.name,id:e.id,value:e.value?.slice(0,60),type:e.type,note:`el.removeAttribute('readonly') then change value`})).slice(0,20),
  // Hidden fields that contain values (not just honeypots)
  hidden_fields_with_values:$$('input[type="hidden"]').filter(e=>e.value&&e.value.length>0).map(e=>({name:e.name,value:e.value.slice(0,80)})).slice(0,30),
  // Submit buttons tied to conditions (check if enabling them skips validation)
  conditional_submits:$$('button[type="submit"],input[type="submit"]').map(e=>({id:e.id,text:e.textContent?.trim().slice(0,40)||e.value,disabled:e.disabled,cls:e.className})).slice(0,10),
  // Display:none or visibility:hidden interactive elements â€” hidden features
  hidden_interactive:(()=>{
    const els=$$('button,a[href],input[type="submit"],form');
    return els.filter(e=>{try{const cs=window.getComputedStyle(e);return cs.display==='none'||cs.visibility==='hidden'||cs.opacity==='0'}catch(e){return false}}).map(e=>({tag:e.tagName,id:e.id,text:e.textContent?.trim().slice(0,60)||null,href:e.href||null,action:e.action||null,cls:e.className})).slice(0,20);
  })(),
  // Max-length attributes (client-only cap, may not be enforced server-side)
  maxlength_fields:$$('input[maxlength],textarea[maxlength]').map(e=>({name:e.name,maxlength:e.maxLength,note:'maxlength is client-side only â€” intercept request to exceed'})).slice(0,15),
};

// â”€â”€ GRAPHQL INTROSPECTION & FIELD SUGGESTION PROBE â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const graphql_probes={};
// Tier-1: endpoints where hooked traffic showed actual GQL body (query/operationName key) â€” highest confidence
const gql_from_body=window._rRequests.filter(r=>r.b&&(r.b.query!==undefined||r.b.operationName!==undefined)).map(r=>r.url).filter(Boolean);
// Tier-2: URL-pattern match on observed network calls â€” may catch static assets or docs pages; lower confidence
const gql_from_url=[...api_calls,...window._rRequests.map(r=>r.url)].filter(u=>u&&/\/graphql|\/gql\b/i.test(u));
const gql_endpoints=[...new Set([...gql_from_body,...gql_from_url])];
if(gql_endpoints.length){
  const ep=gql_endpoints[0];
  graphql_probes.endpoint=ep;
  graphql_probes.all_endpoints=gql_endpoints;
  graphql_probes.traffic_confirmed=gql_from_body.includes(ep);
  // Validate before probing: send minimal __typename query and confirm GQL-shaped response
  // This prevents false positives from URLs that merely contain 'graphql' in a blog post or redirect
  const validated=await safe(async()=>{
    const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:'{__typename}'})});
    if(!r.ok)return{valid:false,status:r.status,reason:`HTTP:${r.status}`};
    const ct=r.headers.get('content-type')||'';
    try{
      const j=await r.json();
      if(j?.data?.__typename)return{valid:true,typename:j.data.__typename,ct};
      if(j?.errors)return{valid:true,note:'errors_only â€” schema likely locked but IS a GQL endpoint',errors:j.errors.map(e=>e.message).slice(0,3),ct};
      return{valid:false,reason:'response_has_no_data_or_errors â€” not a GQL endpoint',ct};
    }catch(e){return{valid:false,reason:'non_json_response â€” not a GQL endpoint'};}
  });
  graphql_probes.validation=validated;
  if(validated?.valid){
    graphql_probes.introspection=await safe(async()=>{
      const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:'{ __schema { types { name kind fields { name type { name kind } } } } }'})});
      if(!r.ok)return`HTTP:${r.status}`;
      const j=await r.json();
      if(!j.data?.__schema)return`BLOCKED: introspection disabled â€” ${JSON.stringify(j.errors||[]).slice(0,100)}`;
      return j.data.__schema?.types?.filter(t=>t.kind==='OBJECT').map(t=>({name:t.name,fields:t.fields?.map(f=>f.name).slice(0,15)})).slice(0,30);
    });
    graphql_probes.batch_enabled=await safe(async()=>{
      const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify([{query:'{__typename}'},{query:'{__typename}'}])});
      if(!r.ok)return`HTTP:${r.status}`;
      const j=await r.clone().json().catch(()=>null);
      return Array.isArray(j)?'BATCH_ENABLED':'BATCH_DISABLED';
    });
    graphql_probes.field_suggestion_probe=await safe(async()=>{
      const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:'{__typ{name}}'})});
      if(!r.ok)return`HTTP:${r.status}`;
      const j=await r.json();
      const errText=JSON.stringify(j.errors||[]);
      const suggestions=errText.match(/Did you mean[^?]*\?/g)||[];
      const fieldHints=errText.match(/"[a-zA-Z_][a-zA-Z0-9_]*"/g)||[];
      return{raw_errors:j.errors?.map(e=>e.message).slice(0,5),suggestions,field_hints:[...new Set(fieldHints)].slice(0,20)};
    });
    graphql_probes.get_method=await safe(async()=>{
      const r=await fetch(`${ep}?query={__typename}`,{method:'GET',credentials:'include'});
      if(!r.ok)return`HTTP:${r.status}`;
      try{const j=await r.json();return j.data||j.errors?`HTTP:${r.status} â€” GET queries accepted (may bypass CSRF)`:`HTTP:${r.status} â€” response not GQL shaped`}catch(e){return`HTTP:${r.status} â€” non-JSON`}
    });
    graphql_probes.alias_overload=await safe(async()=>{
      const aliases=Array.from({length:5},(_,i)=>`q${i}:__typename`).join(' ');
      const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:`{${aliases}}`})});
      if(!r.ok)return`HTTP:${r.status}`;
      const j=await r.json();
      return j.data?`ALIAS_OK: returned ${Object.keys(j.data).length} aliases â€” alias batching may be unthrottled`:`blocked:${JSON.stringify(j).slice(0,80)}`;
    });
    // Depth limit probe â€” detect cost-limit / depth protection
    graphql_probes.depth_probe=await safe(async()=>{
      const deepQ='{a{a{a{a{a{a{a{a{a{a{__typename}}}}}}}}}}}'.replace(/a/g,'__typename');
      const nested='{viewer{id}}';// safe placeholder â€” real probe needs schema knowledge
      const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:'{__typename{__typename{__typename{__typename{__typename}}}}}'})});
      if(!r.ok)return`HTTP:${r.status}`;
      const j=await r.json();
      return j.errors?`DEPTH_LIMITED: ${j.errors[0]?.message?.slice(0,80)}`:'no_depth_error_at_5_levels';
    });
  }else{
    graphql_probes.note='Endpoint did not respond as valid GraphQL â€” probes skipped to prevent false flags. Validate manually if expected.';
  }
}

// â”€â”€ CORS DEEP PROBE â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const cors_deep=await safe(async()=>{
  const evil='https://evil.redteam.test';
  const endpoints=[...new Set(['/api','/api/v1','/api/v2','/graphql',...api_calls.filter(u=>u.startsWith('/'))].slice(0,8))];
  const results={};
  await Promise.allSettled(endpoints.map(async ep=>{
    try{
      const r=await fetch(location.origin+ep,{method:'GET',credentials:'include',headers:{Origin:evil}});
      const acao=r.headers.get('access-control-allow-origin');
      const acac=r.headers.get('access-control-allow-credentials');
      if(acao)results[ep]={acao,acac,critical:acao===evil&&acac==='true'?'CRITICAL: Reflects origin + credentials=true â€” full CORS bypass':null,high:acao==='*'?'HIGH: Wildcard CORS':null}
    }catch(e){}
  }));
  return results;
});

// â”€â”€ NETWORK MAP â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const third_party=new Set(),cdn_origins=new Set();
perf_resources.forEach(u=>{try{const o=new URL(u,location.origin).origin;if(!o.includes(location.hostname)){if(/cdn|static|assets|media|img/i.test(u))cdn_origins.add(o);else third_party.add(o)}}catch(e){}});
const network={
  api_calls:api_calls.slice(0,60),
  xhr_fetch_log:window._rRequests.slice(0,30),
  websockets:window._rSocks.slice(0,20),
  third_party:[...third_party].slice(0,30),
  cdn_origins:[...cdn_origins].slice(0,20),
  dynamic_script_injections:window._rDomMuts.slice(0,10),
  // HTTP methods used â€” flags if any write methods were captured before script ran
  methods_observed:[...new Set(window._rRequests.map(r=>r.m))],
};

// â”€â”€ ROUTING & SPA STATE â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const routing={
  spa:!!window.history.pushState,
  url:location.href,
  params:Object.fromEntries(new URLSearchParams(location.search)),
  hash:location.hash||null,
  history_state:sanitize(window.history.state,0,3),
  next_data:window.__NEXT_DATA__?{page:window.__NEXT_DATA__.page,query:window.__NEXT_DATA__.query,props:sanitize(window.__NEXT_DATA__.props,0,4)}:null,
};

// â”€â”€ USER STATE MINING â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const user_state={};
['user','currentUser','activeUser','loggedInUser','me','profile','account','customer','session','viewer','identity','principal','subject'].forEach(k=>{if(window[k]&&typeof window[k]==='object')user_state[k]=sanitize(window[k],0,4)});
['__APP__','__INITIAL_STATE__','__STATE__','__STORE__','__DATA__','__BOOTSTRAP__','__PRELOADED_STATE__','__SERVER_STATE__','__CLIENT_DATA__','__APP_INITIAL_STATE__','__INITIAL_PROPS__','__APP_PROPS__','bootstrapData','initialState','serverData','pageData','appData','hydrationData'].forEach(k=>{if(window[k])user_state[k]=sanitize(window[k],0,4)});

// â”€â”€ PERMISSIONS & PRIVILEGE ESCALATION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const permissions={};
const perm_re=/admin|isAdmin|isSuperuser|is_admin|is_staff|staff|role|roles|permission|permissions|acl|entitle|entitlement|feature|features|flag|flags|beta|plan|tier|subscription|scopes|grants|capabilities|abilities|policies|privilege/i;
Object.keys(window).forEach(k=>{if(perm_re.test(k)){try{const v=window[k];if(v!==null&&v!==undefined&&typeof v!=='function')permissions[k]=sanitize(v,0,3)}catch(e){}}});
if(fw.redux?.permissions)permissions._redux=fw.redux.permissions;
if(fw.redux?.auth)permissions._redux_auth=fw.redux.auth;

// â”€â”€ FINAL ASSEMBLY â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const elapsed=Math.round(performance.now()-T);
const report={
  _meta:{url:location.href,origin:location.origin,path:location.pathname,ts:new Date().toISOString(),elapsed_ms:elapsed,ua:navigator.userAgent.slice(0,100),version:'v8'},
  frameworks:fw,
  global_window_keys:globalKeys,
  user_state,
  permissions,
  auth,
  postmessage,
  storage,
  security,
  cors_deep,
  dom_secrets,
  leaks,
  idor,
  business_logic:biz,
  timers,
  ui_controls,
  analytics,
  css_frameworks,
  graphql:graphql_probes,
  webpack,
  endpoint_harvest,
  network,
  routing,
};

const prune=v=>{
  if(v===null||v===undefined||v==='')return undefined;
  if(Array.isArray(v)){const a=v.map(prune).filter(x=>x!==undefined);return a.length?a:undefined}
  if(typeof v==='object'){const o={};Object.entries(v).forEach(([k,val])=>{const p=prune(val);if(p!==undefined)o[k]=p});return Object.keys(o).length?o:undefined}
  return v;
};
const clean=prune(report)||report;
console.dir(clean,{depth:null});
console.groupEnd();

const blob=new Blob([JSON.stringify(clean,null,2)],{type:'text/plain'});
const a=document.createElement('a');
a.href=URL.createObjectURL(blob);
a.download=`recon_${location.hostname}_v8_${new Date().toISOString().replace(/[:.]/g,'-').slice(0,-5)}.txt`;
document.body.appendChild(a);a.click();document.body.removeChild(a);URL.revokeObjectURL(a.href);
window._reconReport=clean;
console.log('%câœ… RECON v8 complete â€” window._reconReport ready','color:#0f0;font-weight:bold;font-size:14px');
})();
