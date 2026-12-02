var AuthStackAdmin = (function (exports) {
    'use strict';

    /******************************************************************************
    Copyright (c) Microsoft Corporation.

    Permission to use, copy, modify, and/or distribute this software for any
    purpose with or without fee is hereby granted.

    THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
    REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
    INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
    LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
    OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
    PERFORMANCE OF THIS SOFTWARE.
    ***************************************************************************** */
    /* global Reflect, Promise, SuppressedError, Symbol, Iterator */


    function __decorate(decorators, target, key, desc) {
        var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
        if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
        else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
        return c > 3 && r && Object.defineProperty(target, key, r), r;
    }

    function __classPrivateFieldGet(receiver, state, kind, f) {
        if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
        if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
        return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
    }

    function __classPrivateFieldSet(receiver, state, value, kind, f) {
        if (kind === "m") throw new TypeError("Private method is not writable");
        if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a setter");
        if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot write private member to an object whose class did not declare it");
        return (kind === "a" ? f.call(receiver, value) : f ? f.value = value : state.set(receiver, value)), value;
    }

    typeof SuppressedError === "function" ? SuppressedError : function (error, suppressed, message) {
        var e = new Error(message);
        return e.name = "SuppressedError", e.error = error, e.suppressed = suppressed, e;
    };

    /**
     * @license
     * Copyright 2019 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */
    const t$3=globalThis,e$4=t$3.ShadowRoot&&(void 0===t$3.ShadyCSS||t$3.ShadyCSS.nativeShadow)&&"adoptedStyleSheets"in Document.prototype&&"replace"in CSSStyleSheet.prototype,s$2=Symbol(),o$4=new WeakMap;let n$3 = class n{constructor(t,e,o){if(this._$cssResult$=true,o!==s$2)throw Error("CSSResult is not constructable. Use `unsafeCSS` or `css` instead.");this.cssText=t,this.t=e;}get styleSheet(){let t=this.o;const s=this.t;if(e$4&&void 0===t){const e=void 0!==s&&1===s.length;e&&(t=o$4.get(s)),void 0===t&&((this.o=t=new CSSStyleSheet).replaceSync(this.cssText),e&&o$4.set(s,t));}return t}toString(){return this.cssText}};const r$4=t=>new n$3("string"==typeof t?t:t+"",void 0,s$2),S$1=(s,o)=>{if(e$4)s.adoptedStyleSheets=o.map(t=>t instanceof CSSStyleSheet?t:t.styleSheet);else for(const e of o){const o=document.createElement("style"),n=t$3.litNonce;void 0!==n&&o.setAttribute("nonce",n),o.textContent=e.cssText,s.appendChild(o);}},c$2=e$4?t=>t:t=>t instanceof CSSStyleSheet?(t=>{let e="";for(const s of t.cssRules)e+=s.cssText;return r$4(e)})(t):t;

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */const{is:i$3,defineProperty:e$3,getOwnPropertyDescriptor:h$1,getOwnPropertyNames:r$3,getOwnPropertySymbols:o$3,getPrototypeOf:n$2}=Object,a$1=globalThis,c$1=a$1.trustedTypes,l$1=c$1?c$1.emptyScript:"",p$1=a$1.reactiveElementPolyfillSupport,d$1=(t,s)=>t,u$1={toAttribute(t,s){switch(s){case Boolean:t=t?l$1:null;break;case Object:case Array:t=null==t?t:JSON.stringify(t);}return t},fromAttribute(t,s){let i=t;switch(s){case Boolean:i=null!==t;break;case Number:i=null===t?null:Number(t);break;case Object:case Array:try{i=JSON.parse(t);}catch(t){i=null;}}return i}},f$1=(t,s)=>!i$3(t,s),b$1={attribute:true,type:String,converter:u$1,reflect:false,useDefault:false,hasChanged:f$1};Symbol.metadata??=Symbol("metadata"),a$1.litPropertyMetadata??=new WeakMap;let y$1 = class y extends HTMLElement{static addInitializer(t){this._$Ei(),(this.l??=[]).push(t);}static get observedAttributes(){return this.finalize(),this._$Eh&&[...this._$Eh.keys()]}static createProperty(t,s=b$1){if(s.state&&(s.attribute=false),this._$Ei(),this.prototype.hasOwnProperty(t)&&((s=Object.create(s)).wrapped=true),this.elementProperties.set(t,s),!s.noAccessor){const i=Symbol(),h=this.getPropertyDescriptor(t,i,s);void 0!==h&&e$3(this.prototype,t,h);}}static getPropertyDescriptor(t,s,i){const{get:e,set:r}=h$1(this.prototype,t)??{get(){return this[s]},set(t){this[s]=t;}};return {get:e,set(s){const h=e?.call(this);r?.call(this,s),this.requestUpdate(t,h,i);},configurable:true,enumerable:true}}static getPropertyOptions(t){return this.elementProperties.get(t)??b$1}static _$Ei(){if(this.hasOwnProperty(d$1("elementProperties")))return;const t=n$2(this);t.finalize(),void 0!==t.l&&(this.l=[...t.l]),this.elementProperties=new Map(t.elementProperties);}static finalize(){if(this.hasOwnProperty(d$1("finalized")))return;if(this.finalized=true,this._$Ei(),this.hasOwnProperty(d$1("properties"))){const t=this.properties,s=[...r$3(t),...o$3(t)];for(const i of s)this.createProperty(i,t[i]);}const t=this[Symbol.metadata];if(null!==t){const s=litPropertyMetadata.get(t);if(void 0!==s)for(const[t,i]of s)this.elementProperties.set(t,i);}this._$Eh=new Map;for(const[t,s]of this.elementProperties){const i=this._$Eu(t,s);void 0!==i&&this._$Eh.set(i,t);}this.elementStyles=this.finalizeStyles(this.styles);}static finalizeStyles(s){const i=[];if(Array.isArray(s)){const e=new Set(s.flat(1/0).reverse());for(const s of e)i.unshift(c$2(s));}else void 0!==s&&i.push(c$2(s));return i}static _$Eu(t,s){const i=s.attribute;return  false===i?void 0:"string"==typeof i?i:"string"==typeof t?t.toLowerCase():void 0}constructor(){super(),this._$Ep=void 0,this.isUpdatePending=false,this.hasUpdated=false,this._$Em=null,this._$Ev();}_$Ev(){this._$ES=new Promise(t=>this.enableUpdating=t),this._$AL=new Map,this._$E_(),this.requestUpdate(),this.constructor.l?.forEach(t=>t(this));}addController(t){(this._$EO??=new Set).add(t),void 0!==this.renderRoot&&this.isConnected&&t.hostConnected?.();}removeController(t){this._$EO?.delete(t);}_$E_(){const t=new Map,s=this.constructor.elementProperties;for(const i of s.keys())this.hasOwnProperty(i)&&(t.set(i,this[i]),delete this[i]);t.size>0&&(this._$Ep=t);}createRenderRoot(){const t=this.shadowRoot??this.attachShadow(this.constructor.shadowRootOptions);return S$1(t,this.constructor.elementStyles),t}connectedCallback(){this.renderRoot??=this.createRenderRoot(),this.enableUpdating(true),this._$EO?.forEach(t=>t.hostConnected?.());}enableUpdating(t){}disconnectedCallback(){this._$EO?.forEach(t=>t.hostDisconnected?.());}attributeChangedCallback(t,s,i){this._$AK(t,i);}_$ET(t,s){const i=this.constructor.elementProperties.get(t),e=this.constructor._$Eu(t,i);if(void 0!==e&&true===i.reflect){const h=(void 0!==i.converter?.toAttribute?i.converter:u$1).toAttribute(s,i.type);this._$Em=t,null==h?this.removeAttribute(e):this.setAttribute(e,h),this._$Em=null;}}_$AK(t,s){const i=this.constructor,e=i._$Eh.get(t);if(void 0!==e&&this._$Em!==e){const t=i.getPropertyOptions(e),h="function"==typeof t.converter?{fromAttribute:t.converter}:void 0!==t.converter?.fromAttribute?t.converter:u$1;this._$Em=e;const r=h.fromAttribute(s,t.type);this[e]=r??this._$Ej?.get(e)??r,this._$Em=null;}}requestUpdate(t,s,i,e=false,h){if(void 0!==t){const r=this.constructor;if(false===e&&(h=this[t]),i??=r.getPropertyOptions(t),!((i.hasChanged??f$1)(h,s)||i.useDefault&&i.reflect&&h===this._$Ej?.get(t)&&!this.hasAttribute(r._$Eu(t,i))))return;this.C(t,s,i);} false===this.isUpdatePending&&(this._$ES=this._$EP());}C(t,s,{useDefault:i,reflect:e,wrapped:h},r){i&&!(this._$Ej??=new Map).has(t)&&(this._$Ej.set(t,r??s??this[t]),true!==h||void 0!==r)||(this._$AL.has(t)||(this.hasUpdated||i||(s=void 0),this._$AL.set(t,s)),true===e&&this._$Em!==t&&(this._$Eq??=new Set).add(t));}async _$EP(){this.isUpdatePending=true;try{await this._$ES;}catch(t){Promise.reject(t);}const t=this.scheduleUpdate();return null!=t&&await t,!this.isUpdatePending}scheduleUpdate(){return this.performUpdate()}performUpdate(){if(!this.isUpdatePending)return;if(!this.hasUpdated){if(this.renderRoot??=this.createRenderRoot(),this._$Ep){for(const[t,s]of this._$Ep)this[t]=s;this._$Ep=void 0;}const t=this.constructor.elementProperties;if(t.size>0)for(const[s,i]of t){const{wrapped:t}=i,e=this[s];true!==t||this._$AL.has(s)||void 0===e||this.C(s,void 0,i,e);}}let t=false;const s=this._$AL;try{t=this.shouldUpdate(s),t?(this.willUpdate(s),this._$EO?.forEach(t=>t.hostUpdate?.()),this.update(s)):this._$EM();}catch(s){throw t=false,this._$EM(),s}t&&this._$AE(s);}willUpdate(t){}_$AE(t){this._$EO?.forEach(t=>t.hostUpdated?.()),this.hasUpdated||(this.hasUpdated=true,this.firstUpdated(t)),this.updated(t);}_$EM(){this._$AL=new Map,this.isUpdatePending=false;}get updateComplete(){return this.getUpdateComplete()}getUpdateComplete(){return this._$ES}shouldUpdate(t){return  true}update(t){this._$Eq&&=this._$Eq.forEach(t=>this._$ET(t,this[t])),this._$EM();}updated(t){}firstUpdated(t){}};y$1.elementStyles=[],y$1.shadowRootOptions={mode:"open"},y$1[d$1("elementProperties")]=new Map,y$1[d$1("finalized")]=new Map,p$1?.({ReactiveElement:y$1}),(a$1.reactiveElementVersions??=[]).push("2.1.2");

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */
    const t$2=globalThis,i$2=t=>t,s$1=t$2.trustedTypes,e$2=s$1?s$1.createPolicy("lit-html",{createHTML:t=>t}):void 0,h="$lit$",o$2=`lit$${Math.random().toFixed(9).slice(2)}$`,n$1="?"+o$2,r$2=`<${n$1}>`,l=document,c=()=>l.createComment(""),a=t=>null===t||"object"!=typeof t&&"function"!=typeof t,u=Array.isArray,d=t=>u(t)||"function"==typeof t?.[Symbol.iterator],f="[ \t\n\f\r]",v=/<(?:(!--|\/[^a-zA-Z])|(\/?[a-zA-Z][^>\s]*)|(\/?$))/g,_=/-->/g,m=/>/g,p=RegExp(`>|${f}(?:([^\\s"'>=/]+)(${f}*=${f}*(?:[^ \t\n\f\r"'\`<>=]|("|')|))|$)`,"g"),g=/'/g,$=/"/g,y=/^(?:script|style|textarea|title)$/i,x=t=>(i,...s)=>({_$litType$:t,strings:i,values:s}),b=x(1),E=Symbol.for("lit-noChange"),A=Symbol.for("lit-nothing"),C=new WeakMap,P=l.createTreeWalker(l,129);function V(t,i){if(!u(t)||!t.hasOwnProperty("raw"))throw Error("invalid template strings array");return void 0!==e$2?e$2.createHTML(i):i}const N=(t,i)=>{const s=t.length-1,e=[];let n,l=2===i?"<svg>":3===i?"<math>":"",c=v;for(let i=0;i<s;i++){const s=t[i];let a,u,d=-1,f=0;for(;f<s.length&&(c.lastIndex=f,u=c.exec(s),null!==u);)f=c.lastIndex,c===v?"!--"===u[1]?c=_:void 0!==u[1]?c=m:void 0!==u[2]?(y.test(u[2])&&(n=RegExp("</"+u[2],"g")),c=p):void 0!==u[3]&&(c=p):c===p?">"===u[0]?(c=n??v,d=-1):void 0===u[1]?d=-2:(d=c.lastIndex-u[2].length,a=u[1],c=void 0===u[3]?p:'"'===u[3]?$:g):c===$||c===g?c=p:c===_||c===m?c=v:(c=p,n=void 0);const x=c===p&&t[i+1].startsWith("/>")?" ":"";l+=c===v?s+r$2:d>=0?(e.push(a),s.slice(0,d)+h+s.slice(d)+o$2+x):s+o$2+(-2===d?i:x);}return [V(t,l+(t[s]||"<?>")+(2===i?"</svg>":3===i?"</math>":"")),e]};class S{constructor({strings:t,_$litType$:i},e){let r;this.parts=[];let l=0,a=0;const u=t.length-1,d=this.parts,[f,v]=N(t,i);if(this.el=S.createElement(f,e),P.currentNode=this.el.content,2===i||3===i){const t=this.el.content.firstChild;t.replaceWith(...t.childNodes);}for(;null!==(r=P.nextNode())&&d.length<u;){if(1===r.nodeType){if(r.hasAttributes())for(const t of r.getAttributeNames())if(t.endsWith(h)){const i=v[a++],s=r.getAttribute(t).split(o$2),e=/([.?@])?(.*)/.exec(i);d.push({type:1,index:l,name:e[2],strings:s,ctor:"."===e[1]?I:"?"===e[1]?L:"@"===e[1]?z:H}),r.removeAttribute(t);}else t.startsWith(o$2)&&(d.push({type:6,index:l}),r.removeAttribute(t));if(y.test(r.tagName)){const t=r.textContent.split(o$2),i=t.length-1;if(i>0){r.textContent=s$1?s$1.emptyScript:"";for(let s=0;s<i;s++)r.append(t[s],c()),P.nextNode(),d.push({type:2,index:++l});r.append(t[i],c());}}}else if(8===r.nodeType)if(r.data===n$1)d.push({type:2,index:l});else {let t=-1;for(;-1!==(t=r.data.indexOf(o$2,t+1));)d.push({type:7,index:l}),t+=o$2.length-1;}l++;}}static createElement(t,i){const s=l.createElement("template");return s.innerHTML=t,s}}function M(t,i,s=t,e){if(i===E)return i;let h=void 0!==e?s._$Co?.[e]:s._$Cl;const o=a(i)?void 0:i._$litDirective$;return h?.constructor!==o&&(h?._$AO?.(false),void 0===o?h=void 0:(h=new o(t),h._$AT(t,s,e)),void 0!==e?(s._$Co??=[])[e]=h:s._$Cl=h),void 0!==h&&(i=M(t,h._$AS(t,i.values),h,e)),i}class R{constructor(t,i){this._$AV=[],this._$AN=void 0,this._$AD=t,this._$AM=i;}get parentNode(){return this._$AM.parentNode}get _$AU(){return this._$AM._$AU}u(t){const{el:{content:i},parts:s}=this._$AD,e=(t?.creationScope??l).importNode(i,true);P.currentNode=e;let h=P.nextNode(),o=0,n=0,r=s[0];for(;void 0!==r;){if(o===r.index){let i;2===r.type?i=new k(h,h.nextSibling,this,t):1===r.type?i=new r.ctor(h,r.name,r.strings,this,t):6===r.type&&(i=new Z(h,this,t)),this._$AV.push(i),r=s[++n];}o!==r?.index&&(h=P.nextNode(),o++);}return P.currentNode=l,e}p(t){let i=0;for(const s of this._$AV) void 0!==s&&(void 0!==s.strings?(s._$AI(t,s,i),i+=s.strings.length-2):s._$AI(t[i])),i++;}}class k{get _$AU(){return this._$AM?._$AU??this._$Cv}constructor(t,i,s,e){this.type=2,this._$AH=A,this._$AN=void 0,this._$AA=t,this._$AB=i,this._$AM=s,this.options=e,this._$Cv=e?.isConnected??true;}get parentNode(){let t=this._$AA.parentNode;const i=this._$AM;return void 0!==i&&11===t?.nodeType&&(t=i.parentNode),t}get startNode(){return this._$AA}get endNode(){return this._$AB}_$AI(t,i=this){t=M(this,t,i),a(t)?t===A||null==t||""===t?(this._$AH!==A&&this._$AR(),this._$AH=A):t!==this._$AH&&t!==E&&this._(t):void 0!==t._$litType$?this.$(t):void 0!==t.nodeType?this.T(t):d(t)?this.k(t):this._(t);}O(t){return this._$AA.parentNode.insertBefore(t,this._$AB)}T(t){this._$AH!==t&&(this._$AR(),this._$AH=this.O(t));}_(t){this._$AH!==A&&a(this._$AH)?this._$AA.nextSibling.data=t:this.T(l.createTextNode(t)),this._$AH=t;}$(t){const{values:i,_$litType$:s}=t,e="number"==typeof s?this._$AC(t):(void 0===s.el&&(s.el=S.createElement(V(s.h,s.h[0]),this.options)),s);if(this._$AH?._$AD===e)this._$AH.p(i);else {const t=new R(e,this),s=t.u(this.options);t.p(i),this.T(s),this._$AH=t;}}_$AC(t){let i=C.get(t.strings);return void 0===i&&C.set(t.strings,i=new S(t)),i}k(t){u(this._$AH)||(this._$AH=[],this._$AR());const i=this._$AH;let s,e=0;for(const h of t)e===i.length?i.push(s=new k(this.O(c()),this.O(c()),this,this.options)):s=i[e],s._$AI(h),e++;e<i.length&&(this._$AR(s&&s._$AB.nextSibling,e),i.length=e);}_$AR(t=this._$AA.nextSibling,s){for(this._$AP?.(false,true,s);t!==this._$AB;){const s=i$2(t).nextSibling;i$2(t).remove(),t=s;}}setConnected(t){ void 0===this._$AM&&(this._$Cv=t,this._$AP?.(t));}}class H{get tagName(){return this.element.tagName}get _$AU(){return this._$AM._$AU}constructor(t,i,s,e,h){this.type=1,this._$AH=A,this._$AN=void 0,this.element=t,this.name=i,this._$AM=e,this.options=h,s.length>2||""!==s[0]||""!==s[1]?(this._$AH=Array(s.length-1).fill(new String),this.strings=s):this._$AH=A;}_$AI(t,i=this,s,e){const h=this.strings;let o=false;if(void 0===h)t=M(this,t,i,0),o=!a(t)||t!==this._$AH&&t!==E,o&&(this._$AH=t);else {const e=t;let n,r;for(t=h[0],n=0;n<h.length-1;n++)r=M(this,e[s+n],i,n),r===E&&(r=this._$AH[n]),o||=!a(r)||r!==this._$AH[n],r===A?t=A:t!==A&&(t+=(r??"")+h[n+1]),this._$AH[n]=r;}o&&!e&&this.j(t);}j(t){t===A?this.element.removeAttribute(this.name):this.element.setAttribute(this.name,t??"");}}class I extends H{constructor(){super(...arguments),this.type=3;}j(t){this.element[this.name]=t===A?void 0:t;}}class L extends H{constructor(){super(...arguments),this.type=4;}j(t){this.element.toggleAttribute(this.name,!!t&&t!==A);}}class z extends H{constructor(t,i,s,e,h){super(t,i,s,e,h),this.type=5;}_$AI(t,i=this){if((t=M(this,t,i,0)??A)===E)return;const s=this._$AH,e=t===A&&s!==A||t.capture!==s.capture||t.once!==s.once||t.passive!==s.passive,h=t!==A&&(s===A||e);e&&this.element.removeEventListener(this.name,this,s),h&&this.element.addEventListener(this.name,this,t),this._$AH=t;}handleEvent(t){"function"==typeof this._$AH?this._$AH.call(this.options?.host??this.element,t):this._$AH.handleEvent(t);}}class Z{constructor(t,i,s){this.element=t,this.type=6,this._$AN=void 0,this._$AM=i,this.options=s;}get _$AU(){return this._$AM._$AU}_$AI(t){M(this,t);}}const B=t$2.litHtmlPolyfillSupport;B?.(S,k),(t$2.litHtmlVersions??=[]).push("3.3.2");const D=(t,i,s)=>{const e=s?.renderBefore??i;let h=e._$litPart$;if(void 0===h){const t=s?.renderBefore??null;e._$litPart$=h=new k(i.insertBefore(c(),t),t,void 0,s??{});}return h._$AI(t),h};

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */const s=globalThis;let i$1 = class i extends y$1{constructor(){super(...arguments),this.renderOptions={host:this},this._$Do=void 0;}createRenderRoot(){const t=super.createRenderRoot();return this.renderOptions.renderBefore??=t.firstChild,t}update(t){const r=this.render();this.hasUpdated||(this.renderOptions.isConnected=this.isConnected),super.update(t),this._$Do=D(r,this.renderRoot,this.renderOptions);}connectedCallback(){super.connectedCallback(),this._$Do?.setConnected(true);}disconnectedCallback(){super.disconnectedCallback(),this._$Do?.setConnected(false);}render(){return E}};i$1._$litElement$=true,i$1["finalized"]=true,s.litElementHydrateSupport?.({LitElement:i$1});const o$1=s.litElementPolyfillSupport;o$1?.({LitElement:i$1});(s.litElementVersions??=[]).push("4.2.2");

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */
    const t$1=t=>(e,o)=>{ void 0!==o?o.addInitializer(()=>{customElements.define(t,e);}):customElements.define(t,e);};

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */const o={attribute:true,type:String,converter:u$1,reflect:false,hasChanged:f$1},r$1=(t=o,e,r)=>{const{kind:n,metadata:i}=r;let s=globalThis.litPropertyMetadata.get(i);if(void 0===s&&globalThis.litPropertyMetadata.set(i,s=new Map),"setter"===n&&((t=Object.create(t)).wrapped=true),s.set(r.name,t),"accessor"===n){const{name:o}=r;return {set(r){const n=e.get.call(this);e.set.call(this,r),this.requestUpdate(o,n,t,true,r);},init(e){return void 0!==e&&this.C(o,void 0,t,e),e}}}if("setter"===n){const{name:o}=r;return function(r){const n=this[o];e.call(this,r),this.requestUpdate(o,n,t,true,r);}}throw Error("Unsupported decorator location: "+n)};function n(t){return (e,o)=>"object"==typeof o?r$1(t,e,o):((t,e,o)=>{const r=e.hasOwnProperty(o);return e.constructor.createProperty(o,t),r?Object.getOwnPropertyDescriptor(e,o):void 0})(t,e,o)}

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */function r(r){return n({...r,state:true,attribute:false})}

    /**
     * @license
     * Copyright 2017 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */
    const t={ATTRIBUTE:1},e$1=t=>(...e)=>({_$litDirective$:t,values:e});class i{constructor(t){}get _$AU(){return this._$AM._$AU}_$AT(t,e,i){this._$Ct=t,this._$AM=e,this._$Ci=i;}_$AS(t,e){return this.update(t,e)}update(t,e){return this.render(...e)}}

    /**
     * @license
     * Copyright 2018 Google LLC
     * SPDX-License-Identifier: BSD-3-Clause
     */const e=e$1(class extends i{constructor(t$1){if(super(t$1),t$1.type!==t.ATTRIBUTE||"class"!==t$1.name||t$1.strings?.length>2)throw Error("`classMap()` can only be used in the `class` attribute and must be the only part in the attribute.")}render(t){return " "+Object.keys(t).filter(s=>t[s]).join(" ")+" "}update(s,[i]){if(void 0===this.st){this.st=new Set,void 0!==s.strings&&(this.nt=new Set(s.strings.join(" ").split(/\s/).filter(t=>""!==t)));for(const t in i)i[t]&&!this.nt?.has(t)&&this.st.add(t);return this.render(i)}const r=s.element.classList;for(const t of this.st)t in i||(r.remove(t),this.st.delete(t));for(const t in i){const s=!!i[t];s===this.st.has(t)||this.nt?.has(t)||(s?(r.add(t),this.st.add(t)):(r.remove(t),this.st.delete(t)));}return E}});

    // The brand mark is inlined rather than loaded by URL, so it still renders under a strict
    // img-src CSP and cannot be removed by blocking or stubbing a single asset request. Shared by
    // every component that needs the AuthStack mark and by the admin page, so the drawing exists in
    // exactly one place. It has no size of its own: each sizes it in its own styles.
    const AUTHSTACK_MARK = b `<svg xmlns="http://www.w3.org/2000/svg" viewBox="225.459 222.42 229.082 223.879" aria-hidden="true" focusable="false">
    <polyline points="241,376 241,296 299,238 381,238 439,296 439,376" fill="none" stroke="#0393cb" stroke-width="31" stroke-linecap="round" stroke-linejoin="round"/>
    <line x1="333.86" y1="340.278" x2="346.14" y2="340.278" stroke="#0393cb" stroke-width="36" stroke-linecap="round"/>
    <line x1="315.4" y1="384.278" x2="364.6" y2="384.278" stroke="#0393cb" stroke-width="36" stroke-linecap="round"/>
    <line x1="287" y1="428.278" x2="393" y2="428.278" stroke="#0393cb" stroke-width="36" stroke-linecap="round"/>
</svg>`;

    // Shared bearer-token/fetch state for every admin page component. A single instance so the shell
    // and each page it renders share one in-memory token instead of each re-deriving it.
    class AdminApi {
        constructor() {
            this._root = '';
            this._apiBase = '';
            this._token = null;
            this._refreshing = undefined;
        }
        /** The area's root comes from the page's <base href>, which the server fills in with
         *  /{prefix}/admin/ — not from searching the address for "/admin", which a prefix could itself
         *  contain. Everything before that last /admin is the AuthStack route prefix this page's own API
         *  lives under. */
        init() {
            this._root = new URL(document.baseURI).pathname.replace(/\/+$/, '');
            this._apiBase = this._root.replace(/\/admin$/, '');
        }
        /** /{prefix}/admin, with no trailing slash. */
        get root() {
            return this._root;
        }
        get apiBase() {
            return this._apiBase;
        }
        /** POSTs {apiBase}/refresh — scoped to {prefix}/, so the app's own refresh cookie reaches it —
         *  and stores the returned access token in memory. One at a time: a page that loads several
         *  widgets gets several 401s together, and they share the one refresh in flight. Each used to
         *  make its own, and it was only the backend's grace window that let that work. */
        refresh() {
            // Cleared in finally (which runs after this assignment), so a refresh that has settled is
            // never handed to a later caller.
            this._refreshing ?? (this._refreshing = this._refresh().finally(() => { this._refreshing = undefined; }));
            return this._refreshing;
        }
        async _refresh() {
            try {
                const res = await fetch(`${this._apiBase}/refresh`, { method: 'POST', credentials: 'same-origin' });
                if (!res.ok)
                    return false;
                const body = await res.json();
                // accessTokenInCookie mode has no body token for this page to hold and send as a
                // bearer — the admin API is deliberately bearer-only (see AuthStack-admin-build.md).
                if (!body.accessToken)
                    return false;
                this._token = body.accessToken;
                return true;
            }
            catch {
                return false;
            }
        }
        /** Bearer-authed fetch against the admin API. On a 401 it refreshes once and retries — an
         *  access token expiring mid-session should not sign the admin out, only a session that no
         *  longer refreshes should. Returns null when even the retry cannot get a token. */
        async authFetch(path, init) {
            const attempt = () => fetch(`${this._apiBase}${path}`, {
                ...init,
                headers: {
                    ...init?.headers,
                    ...(this._token ? { Authorization: `Bearer ${this._token}` } : {}),
                },
            });
            let res = await attempt();
            if (res.status === 401) {
                if (!await this.refresh())
                    return null;
                res = await attempt();
            }
            return res;
        }
        /** authFetch, decoded as JSON. 401 (including a failed retry) reports as status 401 so callers
         *  don't need to special-case the null case separately. */
        async getJson(path, init) {
            const res = await this.authFetch(path, init);
            if (res === null)
                return { ok: false, status: 401 };
            if (!res.ok)
                return { ok: false, status: res.status };
            return { ok: true, data: await res.json() };
        }
        /** A write call with no meaningful response body (204, or 200 with nothing worth decoding) —
         *  the admin write endpoints (lock, unlock, sign out everywhere, revoke session) all answer
         *  this way. */
        async writeJson(method, path, body) {
            const res = await this.authFetch(path, {
                method,
                headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
                body: body === undefined ? undefined : JSON.stringify(body),
            });
            if (res === null)
                return { ok: false, status: 401 };
            if (!res.ok)
                return { ok: false, status: res.status };
            return { ok: true, data: undefined };
        }
        /** POSTs or PUTs a JSON body and decodes the answer, a refusal's included, for a form that shows
         *  what each field was refused for. */
        async sendJson(method, path, body) {
            const res = await this.authFetch(path, {
                method,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
            if (res === null)
                return { ok: false, status: 401, refusal: null };
            const answer = await res.json().catch(() => null);
            if (res.ok)
                return { ok: true, status: res.status, data: answer };
            const refusal = answer && typeof answer === 'object' && 'message' in answer ? answer : null;
            return { ok: false, status: res.status, refusal };
        }
        postJson(path, body) {
            return this.writeJson('POST', path, body);
        }
        deleteJson(path) {
            return this.writeJson('DELETE', path);
        }
    }
    const adminApi = new AdminApi();

    /** Parses the path below the area's root into a route. Unknown paths — including the root itself —
     *  fall back to the Dashboard rather than a dead end, matching the page being "the same HTML for
     *  every path so deep links work" one level up at the server. */
    function parseRoute() {
        const root = adminApi.root;
        const rest = location.pathname.startsWith(root)
            ? location.pathname.slice(root.length)
            : '';
        const parts = rest.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
        if (parts[0] === 'users' && parts[1])
            return { page: 'user', userId: decodeSegment(parts[1]) };
        if (parts[0] === 'users')
            return { page: 'users' };
        if (parts[0] === 'config')
            return { page: 'config' };
        // The add form has a top-level path of its own: any word under /saml/ could be a provider's id.
        if (parts[0] === 'saml-add')
            return { page: 'saml-add' };
        if (parts[0] === 'saml' && parts[1] && parts[2] === 'edit')
            return { page: 'saml-edit', providerId: decodeSegment(parts[1]) };
        if (parts[0] === 'saml' && parts[1])
            return { page: 'saml', providerId: decodeSegment(parts[1]) };
        if (parts[0] === 'saml')
            return { page: 'saml-list' };
        return { page: 'dashboard' };
    }
    // An address can be typed or mangled by hand. A stray `%` is not a valid escape and makes
    // decodeURIComponent throw, which would leave the page blank. The segment then stays as it was, and
    // the user page answers "No such user." for it like for any other unknown id.
    function decodeSegment(segment) {
        try {
            return decodeURIComponent(segment);
        }
        catch {
            return segment;
        }
    }
    /** The real address of a path below the area's root, for a link's href. */
    function adminHref(path) {
        return `${adminApi.root}${path}`;
    }
    /** Pushes a path below the area's root and fires a popstate so admin-app re-renders — the same
     *  pattern the portal admin's adminNavigate uses. */
    function adminNavigate(path) {
        history.pushState({}, '', adminHref(path));
        window.dispatchEvent(new PopStateEvent('popstate'));
    }
    /** A link's click handler. A plain click moves within the page; a modified one (new tab, new
     *  window) is left to the browser, which opens the link's real address. */
    function adminLinkClick(e, path) {
        if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)
            return;
        e.preventDefault();
        adminNavigate(path);
    }

    // Same technique as the host app's own toggle (an explicit data-theme attribute overrides the
    // system setting), kept separate and scoped to this page's own storage — the admin area is its
    // own origin-relative page and shares no state with whatever app hosts AuthStack.
    const STORAGE_KEY = 'authstack-admin-theme';
    function initTheme() {
        try {
            const saved = localStorage.getItem(STORAGE_KEY);
            if (saved === 'dark' || saved === 'light')
                document.documentElement.setAttribute('data-theme', saved);
        }
        catch { /* localStorage unavailable (private mode, blocked storage) — falls back to prefers-color-scheme */ }
    }
    function toggleTheme() {
        const next = isDark() ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next);
        try {
            localStorage.setItem(STORAGE_KEY, next);
        }
        catch { /* best effort — the toggle still works for this page load */ }
    }
    function isDark() {
        if (document.documentElement.getAttribute('data-theme') === 'dark')
            return true;
        if (document.documentElement.getAttribute('data-theme') === 'light')
            return false;
        return window.matchMedia('(prefers-color-scheme: dark)').matches;
    }

    // Date-range resolution for the admin dashboard's period dropdown. Mirrors the portal's own
    // dashboard-periods.ts key format exactly, so a key resolved here matches one the backend's
    // Statistics/StatsPeriods.cs computes for the same moment — both derive it in UTC for that reason.
    const RANGE_LABELS = {
        today: 'Today',
        week: 'This week',
        month: 'This month',
        year: 'This year',
        'all-time': 'All time',
    };
    const pad = (n) => String(n).padStart(2, '0');
    const dayKey = (d) => `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
    const monthKey = (d) => `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}`;
    /** ISO-8601 week key ("YYYY-Www") for the UTC calendar day of {@link d}. Mirrors .NET's
     *  System.Globalization.ISOWeek, which StatsPeriods.cs uses on the backend. */
    function isoWeekKey(d) {
        const date = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
        const dayNum = (date.getUTCDay() + 6) % 7; // Mon=0 … Sun=6
        date.setUTCDate(date.getUTCDate() - dayNum + 3); // Thursday of this ISO week
        const isoYear = date.getUTCFullYear();
        const firstThursday = new Date(Date.UTC(isoYear, 0, 4));
        const firstDayNum = (firstThursday.getUTCDay() + 6) % 7;
        firstThursday.setUTCDate(firstThursday.getUTCDate() - firstDayNum + 3);
        const week = 1 + Math.round((date.getTime() - firstThursday.getTime()) / (7 * 24 * 60 * 60 * 1000));
        return `${isoYear}-W${pad(week)}`;
    }
    /** The range as a phrase to append to a figure — "+3 new **this week**". Empty for all-time, where
     *  the counter already covers everything and a suffix would only add noise. */
    function periodPhrase(range) {
        return range === 'all-time' ? '' : RANGE_LABELS[range].toLowerCase();
    }
    /** Resolves a dropdown selection to the stats bucket key to request. */
    function resolveRange(range, now = new Date()) {
        switch (range) {
            case 'today': return dayKey(now);
            case 'week': return isoWeekKey(now);
            case 'month': return monthKey(now);
            case 'year': return String(now.getUTCFullYear());
            case 'all-time': return 'all-time';
        }
    }

    var _AdminDashboardPage__stats_accessor_storage, _AdminDashboardPage__range_accessor_storage, _AdminDashboardPage__loading_accessor_storage, _AdminDashboardPage__error_accessor_storage, _AdminDashboardPage__backfilling_accessor_storage;
    const RANGES = Object.keys(RANGE_LABELS);
    function fmtNum(n) {
        return n.toLocaleString();
    }
    let AdminDashboardPage = class AdminDashboardPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminDashboardPage__stats_accessor_storage.set(this, null);
            _AdminDashboardPage__range_accessor_storage.set(this, 'today');
            _AdminDashboardPage__loading_accessor_storage.set(this, true);
            _AdminDashboardPage__error_accessor_storage.set(this, null);
            _AdminDashboardPage__backfilling_accessor_storage.set(this, false);
        }
        get _stats() { return __classPrivateFieldGet(this, _AdminDashboardPage__stats_accessor_storage, "f"); }
        set _stats(value) { __classPrivateFieldSet(this, _AdminDashboardPage__stats_accessor_storage, value, "f"); }
        get _range() { return __classPrivateFieldGet(this, _AdminDashboardPage__range_accessor_storage, "f"); }
        set _range(value) { __classPrivateFieldSet(this, _AdminDashboardPage__range_accessor_storage, value, "f"); }
        get _loading() { return __classPrivateFieldGet(this, _AdminDashboardPage__loading_accessor_storage, "f"); }
        set _loading(value) { __classPrivateFieldSet(this, _AdminDashboardPage__loading_accessor_storage, value, "f"); }
        get _error() { return __classPrivateFieldGet(this, _AdminDashboardPage__error_accessor_storage, "f"); }
        set _error(value) { __classPrivateFieldSet(this, _AdminDashboardPage__error_accessor_storage, value, "f"); }
        get _backfilling() { return __classPrivateFieldGet(this, _AdminDashboardPage__backfilling_accessor_storage, "f"); }
        set _backfilling(value) { __classPrivateFieldSet(this, _AdminDashboardPage__backfilling_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        connectedCallback() {
            super.connectedCallback();
            void this._load();
        }
        async _load() {
            this._loading = true;
            this._error = null;
            const result = await adminApi.getJson(`/admin/api/stats?period=${resolveRange(this._range)}`);
            this._loading = false;
            if (!result.ok) {
                this._error = `Could not load stats (${result.status}).`;
                return;
            }
            this._stats = result.data;
        }
        _onRange(e) {
            this._range = e.target.value;
            void this._load();
        }
        async _onBackfill() {
            this._backfilling = true;
            await adminApi.getJson('/admin/api/setup/backfill', { method: 'POST' });
            this._backfilling = false;
            void this._load();
        }
        render() {
            return b `
            <div class="rl-column rl-gap-2xl">
                <div class="admin-dashboard-head rl-row rl-justify-between rl-align-center rl-gap-l">
                    <h1>Dashboard</h1>
                    <select class="admin-select" @change=${this._onRange}>
                        ${RANGES.map(r => b `
                            <option value=${r} ?selected=${this._range === r}>${RANGE_LABELS[r]}</option>
                        `)}
                    </select>
                </div>

                ${this._loading ? b `<p>Loading…</p>` : A}
                ${this._error ? b `<p role="alert">${this._error}</p>` : A}

                ${this._stats?.needsSetup ? this._setupBanner() : A}

                ${this._stats && !this._loading ? this._cards(this._stats) : A}
            </div>
        `;
        }
        _setupBanner() {
            return b `
            <div class="admin-setup-banner rl-row rl-justify-between rl-align-center rl-gap-m">
                <span>No sign-up history yet — rebuild it from existing users' sign-up dates.</span>
                <button type="button" ?disabled=${this._backfilling} @click=${this._onBackfill}>
                    ${this._backfilling ? 'Rebuilding…' : 'Rebuild sign-up history'}
                </button>
            </div>
        `;
        }
        _cards(stats) {
            const { current, allTime, lockedUsers } = stats;
            const phrase = periodPhrase(this._range);
            return b `
            <div class="admin-stat-grid rl-grid rl-grid-fill-m rl-gap-m">
                <div class="admin-stat-card">
                    <div class="admin-stat-card__label">Total Users</div>
                    <div class="admin-stat-card__value">${fmtNum(allTime.signUps)}</div>
                    ${current.signUps > 0
            ? b `<div class="admin-stat-card__delta">+${fmtNum(current.signUps)} new ${phrase}</div>`
            : A}
                </div>

                <div class="admin-stat-card">
                    <div class="admin-stat-card__label">Active Users${phrase ? ` (${phrase})` : ' (all time)'}</div>
                    <div class="admin-stat-card__value">${fmtNum(current.activeUsers)}</div>
                </div>

                <div class="admin-stat-card ${lockedUsers > 0 ? 'admin-stat-card--danger' : ''}">
                    <div class="admin-stat-card__label">Locked Users</div>
                    <div class="admin-stat-card__value">${fmtNum(lockedUsers)}</div>
                </div>
            </div>
        `;
        }
    };
    _AdminDashboardPage__stats_accessor_storage = new WeakMap();
    _AdminDashboardPage__range_accessor_storage = new WeakMap();
    _AdminDashboardPage__loading_accessor_storage = new WeakMap();
    _AdminDashboardPage__error_accessor_storage = new WeakMap();
    _AdminDashboardPage__backfilling_accessor_storage = new WeakMap();
    __decorate([
        r()
    ], AdminDashboardPage.prototype, "_stats", null);
    __decorate([
        r()
    ], AdminDashboardPage.prototype, "_range", null);
    __decorate([
        r()
    ], AdminDashboardPage.prototype, "_loading", null);
    __decorate([
        r()
    ], AdminDashboardPage.prototype, "_error", null);
    __decorate([
        r()
    ], AdminDashboardPage.prototype, "_backfilling", null);
    AdminDashboardPage = __decorate([
        t$1('admin-dashboard-page')
    ], AdminDashboardPage);

    var _AdminUsersPage__rows_accessor_storage, _AdminUsersPage__loading_accessor_storage, _AdminUsersPage__error_accessor_storage, _AdminUsersPage__searchInput_accessor_storage, _AdminUsersPage__activeSearch_accessor_storage, _AdminUsersPage__nextCursor_accessor_storage, _AdminUsersPage__pageIndex_accessor_storage;
    var AdminUsersPage_1;
    let AdminUsersPage = AdminUsersPage_1 = class AdminUsersPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminUsersPage__rows_accessor_storage.set(this, []);
            _AdminUsersPage__loading_accessor_storage.set(this, true);
            _AdminUsersPage__error_accessor_storage.set(this, null);
            _AdminUsersPage__searchInput_accessor_storage.set(this, '');
            _AdminUsersPage__activeSearch_accessor_storage.set(this, null);
            _AdminUsersPage__nextCursor_accessor_storage.set(this, null);
            _AdminUsersPage__pageIndex_accessor_storage.set(this, 0);
            // Cursors used to reach each page so far, so "Previous" can go back through a cursor that
            // only ever points forward — index 0 is always the first page's null cursor.
            this._cursorHistory = [null];
        }
        get _rows() { return __classPrivateFieldGet(this, _AdminUsersPage__rows_accessor_storage, "f"); }
        set _rows(value) { __classPrivateFieldSet(this, _AdminUsersPage__rows_accessor_storage, value, "f"); }
        get _loading() { return __classPrivateFieldGet(this, _AdminUsersPage__loading_accessor_storage, "f"); }
        set _loading(value) { __classPrivateFieldSet(this, _AdminUsersPage__loading_accessor_storage, value, "f"); }
        get _error() { return __classPrivateFieldGet(this, _AdminUsersPage__error_accessor_storage, "f"); }
        set _error(value) { __classPrivateFieldSet(this, _AdminUsersPage__error_accessor_storage, value, "f"); }
        get _searchInput() { return __classPrivateFieldGet(this, _AdminUsersPage__searchInput_accessor_storage, "f"); }
        set _searchInput(value) { __classPrivateFieldSet(this, _AdminUsersPage__searchInput_accessor_storage, value, "f"); }
        // Non-null while showing a search result rather than a paginated listing — Next/Previous are
        // meaningless against an exact-match result, which is always a single page.
        get _activeSearch() { return __classPrivateFieldGet(this, _AdminUsersPage__activeSearch_accessor_storage, "f"); }
        set _activeSearch(value) { __classPrivateFieldSet(this, _AdminUsersPage__activeSearch_accessor_storage, value, "f"); }
        get _nextCursor() { return __classPrivateFieldGet(this, _AdminUsersPage__nextCursor_accessor_storage, "f"); }
        set _nextCursor(value) { __classPrivateFieldSet(this, _AdminUsersPage__nextCursor_accessor_storage, value, "f"); }
        get _pageIndex() { return __classPrivateFieldGet(this, _AdminUsersPage__pageIndex_accessor_storage, "f"); }
        set _pageIndex(value) { __classPrivateFieldSet(this, _AdminUsersPage__pageIndex_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        connectedCallback() {
            super.connectedCallback();
            void this._load(null);
        }
        async _load(cursor, search) {
            this._loading = true;
            this._error = null;
            const params = new URLSearchParams();
            if (search) {
                if (search.includes('@'))
                    params.set('email', search);
                else
                    params.set('userId', search);
            }
            else if (cursor) {
                params.set('cursor', cursor);
            }
            const qs = params.toString();
            const result = await adminApi.getJson(`/admin/api/users${qs ? `?${qs}` : ''}`);
            this._loading = false;
            if (!result.ok) {
                this._error = `Could not load users (${result.status}).`;
                return;
            }
            this._rows = result.data.users;
            this._nextCursor = search ? null : result.data.nextCursor;
        }
        _next() {
            if (this._nextCursor === null)
                return;
            this._cursorHistory.push(this._nextCursor);
            this._pageIndex++;
            void this._load(this._nextCursor);
        }
        _previous() {
            if (this._pageIndex === 0)
                return;
            this._pageIndex--;
            void this._load(this._cursorHistory[this._pageIndex]);
        }
        _onSearchSubmit(e) {
            e.preventDefault();
            const term = this._searchInput.trim();
            if (!term)
                return;
            this._activeSearch = term;
            this._pageIndex = 0;
            this._cursorHistory = [null];
            void this._load(null, term);
        }
        _clearSearch() {
            this._searchInput = '';
            this._activeSearch = null;
            this._pageIndex = 0;
            this._cursorHistory = [null];
            void this._load(null);
        }
        static _userPath(userId) {
            return `/users/${encodeURIComponent(userId)}`;
        }
        // A click anywhere on the row opens the user, for a mouse. The email link inside it is what a
        // keyboard or a screen reader reaches, and it handles its own click, so the row leaves that one alone.
        _onRowClick(e) {
            if (e.target.closest('a'))
                return;
            adminNavigate(AdminUsersPage_1._userPath(e.currentTarget.dataset.userId));
        }
        _onUserLinkClick(e) {
            adminLinkClick(e, AdminUsersPage_1._userPath(e.currentTarget.dataset.userId));
        }
        static _formatDate(iso) {
            const d = new Date(iso);
            return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
        }
        render() {
            return b `
            <h1>Users</h1>
            <form class="admin-search rl-row rl-gap-s" @submit=${this._onSearchSubmit}>
                <input
                    type="text"
                    aria-label="Search by exact email or user id"
                    placeholder="Exact email or user id"
                    .value=${this._searchInput}
                    @input=${(e) => { this._searchInput = e.target.value; }} />
                <button type="submit">Search</button>
                ${this._activeSearch ? b `<button type="button" @click=${this._clearSearch}>Clear</button>` : A}
            </form>

            ${this._loading ? b `<p>Loading…</p>` : A}
            ${this._error ? b `<p role="alert">${this._error}</p>` : A}

            ${!this._loading && !this._error ? b `
                ${this._rows.length === 0 ? b `<p>No users found.</p>` : b `
                    <table class="admin-table">
                        <thead>
                            <tr>
                                <th>Email</th>
                                <th>Name</th>
                                <th>Created</th>
                                <th>Last sign-in</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${this._rows.map(row => b `
                                <tr class="admin-table__row" data-user-id=${row.userId} @click=${this._onRowClick}>
                                    <td>
                                        <a href=${adminHref(AdminUsersPage_1._userPath(row.userId))}
                                           data-user-id=${row.userId}
                                           @click=${this._onUserLinkClick}>${row.email}</a>
                                    </td>
                                    <td>${row.name}</td>
                                    <td>${AdminUsersPage_1._formatDate(row.createdAt)}</td>
                                    <td>${AdminUsersPage_1._formatDate(row.lastLoginAt)}</td>
                                    <td>${row.lockedAt
            ? b `<span class="admin-status admin-status--locked">Locked</span>`
            : b `<span class="admin-status">Active</span>`}</td>
                                </tr>
                            `)}
                        </tbody>
                    </table>
                `}
                ${!this._activeSearch ? b `
                    <div class="admin-pagination rl-row rl-gap-s">
                        <button type="button" ?disabled=${this._pageIndex === 0} @click=${this._previous}>Previous</button>
                        <button type="button" ?disabled=${this._nextCursor === null} @click=${this._next}>Next</button>
                    </div>
                ` : A}
            ` : A}
        `;
        }
    };
    _AdminUsersPage__rows_accessor_storage = new WeakMap();
    _AdminUsersPage__loading_accessor_storage = new WeakMap();
    _AdminUsersPage__error_accessor_storage = new WeakMap();
    _AdminUsersPage__searchInput_accessor_storage = new WeakMap();
    _AdminUsersPage__activeSearch_accessor_storage = new WeakMap();
    _AdminUsersPage__nextCursor_accessor_storage = new WeakMap();
    _AdminUsersPage__pageIndex_accessor_storage = new WeakMap();
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_rows", null);
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_loading", null);
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_error", null);
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_searchInput", null);
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_activeSearch", null);
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_nextCursor", null);
    __decorate([
        r()
    ], AdminUsersPage.prototype, "_pageIndex", null);
    AdminUsersPage = AdminUsersPage_1 = __decorate([
        t$1('admin-users-page')
    ], AdminUsersPage);

    var _AdminUserDetailPage_userId_accessor_storage, _AdminUserDetailPage__user_accessor_storage, _AdminUserDetailPage__loading_accessor_storage, _AdminUserDetailPage__error_accessor_storage, _AdminUserDetailPage__notFound_accessor_storage, _AdminUserDetailPage__working_accessor_storage;
    var AdminUserDetailPage_1;
    const ACTION_LABELS = {
        lock: 'Locked',
        unlock: 'Unlocked',
        sign_out_everywhere: 'Signed out everywhere',
        revoke_session: 'Revoked a session',
    };
    let AdminUserDetailPage = AdminUserDetailPage_1 = class AdminUserDetailPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminUserDetailPage_userId_accessor_storage.set(this, '');
            _AdminUserDetailPage__user_accessor_storage.set(this, null);
            _AdminUserDetailPage__loading_accessor_storage.set(this, true);
            _AdminUserDetailPage__error_accessor_storage.set(this, null);
            _AdminUserDetailPage__notFound_accessor_storage.set(this, false);
            _AdminUserDetailPage__working_accessor_storage.set(this, false);
        }
        get userId() { return __classPrivateFieldGet(this, _AdminUserDetailPage_userId_accessor_storage, "f"); }
        set userId(value) { __classPrivateFieldSet(this, _AdminUserDetailPage_userId_accessor_storage, value, "f"); }
        get _user() { return __classPrivateFieldGet(this, _AdminUserDetailPage__user_accessor_storage, "f"); }
        set _user(value) { __classPrivateFieldSet(this, _AdminUserDetailPage__user_accessor_storage, value, "f"); }
        get _loading() { return __classPrivateFieldGet(this, _AdminUserDetailPage__loading_accessor_storage, "f"); }
        set _loading(value) { __classPrivateFieldSet(this, _AdminUserDetailPage__loading_accessor_storage, value, "f"); }
        get _error() { return __classPrivateFieldGet(this, _AdminUserDetailPage__error_accessor_storage, "f"); }
        set _error(value) { __classPrivateFieldSet(this, _AdminUserDetailPage__error_accessor_storage, value, "f"); }
        get _notFound() { return __classPrivateFieldGet(this, _AdminUserDetailPage__notFound_accessor_storage, "f"); }
        set _notFound(value) { __classPrivateFieldSet(this, _AdminUserDetailPage__notFound_accessor_storage, value, "f"); }
        get _working() { return __classPrivateFieldGet(this, _AdminUserDetailPage__working_accessor_storage, "f"); }
        set _working(value) { __classPrivateFieldSet(this, _AdminUserDetailPage__working_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        // The next user's page starts empty: the previous user's data and actions must not show, and
        // none of it be acted on, while the next one loads.
        willUpdate(changed) {
            if (changed.has('userId'))
                this._user = null;
        }
        // The only place a load starts from: the first render has `userId` among its changes, so a load
        // in connectedCallback as well would ask for the same user twice.
        updated(changed) {
            if (changed.has('userId'))
                void this._load();
        }
        async _load() {
            const userId = this.userId;
            if (!userId)
                return;
            this._loading = true;
            this._error = null;
            this._notFound = false;
            const result = await adminApi.getJson(`/admin/api/users/${encodeURIComponent(userId)}`);
            // The page moved on to another user while this answer was on its way.
            if (userId !== this.userId)
                return;
            this._loading = false;
            if (!result.ok) {
                if (result.status === 404)
                    this._notFound = true;
                else
                    this._error = `Could not load this user (${result.status}).`;
                return;
            }
            this._user = result.data;
        }
        async _onLock() {
            if (this._working)
                return;
            const reason = window.prompt('Reason (optional, shown to admins only):');
            // Cancel is a refusal to lock, not an empty reason: only OK goes ahead.
            if (reason === null)
                return;
            this._working = true;
            const result = await adminApi.postJson(`/admin/api/users/${encodeURIComponent(this.userId)}/lock`, { reason });
            this._working = false;
            if (result.ok) {
                void this._load();
                return;
            }
            this._error = result.status === 400
                ? "You can't lock your own account."
                : `Could not lock this user (${result.status}).`;
        }
        async _onUnlock() {
            if (this._working)
                return;
            this._working = true;
            const result = await adminApi.postJson(`/admin/api/users/${encodeURIComponent(this.userId)}/unlock`);
            this._working = false;
            if (result.ok) {
                void this._load();
                return;
            }
            this._error = `Could not unlock this user (${result.status}).`;
        }
        async _onSignOutEverywhere() {
            if (this._working)
                return;
            if (!window.confirm(`Sign ${this._user?.email ?? 'this user'} out of every session? They will have to sign in again.`))
                return;
            this._working = true;
            const result = await adminApi.postJson(`/admin/api/users/${encodeURIComponent(this.userId)}/sessions/sign-out-everywhere`);
            this._working = false;
            if (result.ok) {
                void this._load();
                return;
            }
            this._error = `Could not sign this user out (${result.status}).`;
        }
        async _onRevokeSession(fingerprint) {
            if (this._working)
                return;
            if (!window.confirm(`Revoke session ${fingerprint}? Whoever is using it will be signed out.`))
                return;
            this._working = true;
            const result = await adminApi.deleteJson(`/admin/api/users/${encodeURIComponent(this.userId)}/sessions/${fingerprint}`);
            this._working = false;
            if (result.ok) {
                void this._load();
                return;
            }
            this._error = `Could not revoke this session (${result.status}).`;
        }
        static _formatDate(iso) {
            const d = new Date(iso);
            return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
        }
        _backToUsers(e) {
            adminLinkClick(e, '/users');
        }
        render() {
            return b `
            <a href=${adminHref('/users')} @click=${this._backToUsers}>&larr; Users</a>

            ${this._loading ? b `<p>Loading…</p>` : A}
            ${this._notFound ? b `<p>No such user.</p>` : A}
            ${this._error ? b `<p role="alert">${this._error}</p>` : A}

            ${this._user ? b `
                <h1>${this._user.name || this._user.email}</h1>
                <dl class="admin-profile">
                    <dt>Email</dt><dd>${this._user.email}</dd>
                    <dt>Created</dt><dd>${AdminUserDetailPage_1._formatDate(this._user.createdAt)}</dd>
                    <dt>Last sign-in</dt><dd>${AdminUserDetailPage_1._formatDate(this._user.lastLoginAt)}</dd>
                    <dt>Status</dt>
                    <dd>
                        ${this._user.lockedAt
            ? b `Locked ${AdminUserDetailPage_1._formatDate(this._user.lockedAt)}${this._user.lockReason ? b ` — ${this._user.lockReason}` : A}`
            : 'Active'}
                    </dd>
                </dl>

                <div class="rl-row rl-gap-s">
                    ${this._user.lockedAt
            ? b `<button class="admin-btn" ?disabled=${this._working} @click=${this._onUnlock}>Unlock</button>`
            : b `<button class="admin-btn admin-btn--danger" ?disabled=${this._working} @click=${this._onLock}>Lock account</button>`}
                    <button class="admin-btn admin-btn--danger" ?disabled=${this._working} @click=${this._onSignOutEverywhere}>Sign out everywhere</button>
                </div>

                <h2>Provider identities</h2>
                ${this._user.identities.length === 0 ? b `<p>None — signed in by magic link only.</p>` : b `
                    <table class="admin-table">
                        <thead><tr><th>Provider</th><th>First seen</th><th>Last seen</th></tr></thead>
                        <tbody>
                            ${this._user.identities.map(i => b `
                                <tr>
                                    <td>${i.provider}</td>
                                    <td>${AdminUserDetailPage_1._formatDate(i.firstSeenAt)}</td>
                                    <td>${AdminUserDetailPage_1._formatDate(i.lastSeenAt)}</td>
                                </tr>
                            `)}
                        </tbody>
                    </table>
                `}

                <h2>Active sessions</h2>
                ${this._user.sessions.length === 0 ? b `<p>No active sessions.</p>` : b `
                    <table class="admin-table">
                        <thead><tr><th>Session</th><th>Signed in via</th><th>Signed in at</th><th>Expires</th><th></th></tr></thead>
                        <tbody>
                            ${this._user.sessions.map(s => b `
                                <tr>
                                    <td><code>${s.fingerprint}</code></td>
                                    <td>${s.provider}</td>
                                    <td>${AdminUserDetailPage_1._formatDate(s.loginAt)}</td>
                                    <td>${AdminUserDetailPage_1._formatDate(s.expiresAt)}</td>
                                    <td>
                                        <button
                                            class="admin-btn admin-btn--danger"
                                            ?disabled=${this._working}
                                            @click=${() => this._onRevokeSession(s.fingerprint)}>
                                            Revoke
                                        </button>
                                    </td>
                                </tr>
                            `)}
                        </tbody>
                    </table>
                `}

                <h2>Admin activity</h2>
                ${this._user.auditHistory.length === 0 ? b `<p>No admin actions recorded for this user.</p>` : b `
                    <table class="admin-table">
                        <thead><tr><th>When</th><th>Admin</th><th>Action</th><th>Detail</th></tr></thead>
                        <tbody>
                            ${this._user.auditHistory.map(a => b `
                                <tr>
                                    <td>${AdminUserDetailPage_1._formatDate(a.createdAt)}</td>
                                    <td>${a.actorId}</td>
                                    <td>${ACTION_LABELS[a.action] ?? a.action}</td>
                                    <td>${a.action === 'revoke_session' && a.detail
            ? b `<code>${a.detail}</code>`
            : (a.detail ?? '—')}</td>
                                </tr>
                            `)}
                        </tbody>
                    </table>
                `}
            ` : A}
        `;
        }
    };
    _AdminUserDetailPage_userId_accessor_storage = new WeakMap();
    _AdminUserDetailPage__user_accessor_storage = new WeakMap();
    _AdminUserDetailPage__loading_accessor_storage = new WeakMap();
    _AdminUserDetailPage__error_accessor_storage = new WeakMap();
    _AdminUserDetailPage__notFound_accessor_storage = new WeakMap();
    _AdminUserDetailPage__working_accessor_storage = new WeakMap();
    __decorate([
        n({ type: String })
    ], AdminUserDetailPage.prototype, "userId", null);
    __decorate([
        r()
    ], AdminUserDetailPage.prototype, "_user", null);
    __decorate([
        r()
    ], AdminUserDetailPage.prototype, "_loading", null);
    __decorate([
        r()
    ], AdminUserDetailPage.prototype, "_error", null);
    __decorate([
        r()
    ], AdminUserDetailPage.prototype, "_notFound", null);
    __decorate([
        r()
    ], AdminUserDetailPage.prototype, "_working", null);
    AdminUserDetailPage = AdminUserDetailPage_1 = __decorate([
        t$1('admin-user-detail-page')
    ], AdminUserDetailPage);

    var _AdminConfigPage__providers_accessor_storage, _AdminConfigPage__settings_accessor_storage, _AdminConfigPage__loading_accessor_storage, _AdminConfigPage__error_accessor_storage;
    var AdminConfigPage_1;
    /**
     * Read-only diagnostic: which OAuth providers this deployment has wired up, and enough of each
     * one's identity to confirm it's the credential you meant to deploy — the full client id (already
     * not secret: it travels to the browser in every authorization-code redirect) and a short
     * fingerprint of the client secret, never the secret itself. Compare a fingerprint here against one
     * from another environment to tell "same secret" from "different secret" without either ever
     * showing its actual characters. Also the non-secret session/token settings that shape sign-in
     * behaviour, so a redirect or callback-URL bug can be checked here instead of by reading deployed
     * config directly.
     */
    let AdminConfigPage = AdminConfigPage_1 = class AdminConfigPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminConfigPage__providers_accessor_storage.set(this, []);
            _AdminConfigPage__settings_accessor_storage.set(this, null);
            _AdminConfigPage__loading_accessor_storage.set(this, true);
            _AdminConfigPage__error_accessor_storage.set(this, null);
        }
        get _providers() { return __classPrivateFieldGet(this, _AdminConfigPage__providers_accessor_storage, "f"); }
        set _providers(value) { __classPrivateFieldSet(this, _AdminConfigPage__providers_accessor_storage, value, "f"); }
        get _settings() { return __classPrivateFieldGet(this, _AdminConfigPage__settings_accessor_storage, "f"); }
        set _settings(value) { __classPrivateFieldSet(this, _AdminConfigPage__settings_accessor_storage, value, "f"); }
        get _loading() { return __classPrivateFieldGet(this, _AdminConfigPage__loading_accessor_storage, "f"); }
        set _loading(value) { __classPrivateFieldSet(this, _AdminConfigPage__loading_accessor_storage, value, "f"); }
        get _error() { return __classPrivateFieldGet(this, _AdminConfigPage__error_accessor_storage, "f"); }
        set _error(value) { __classPrivateFieldSet(this, _AdminConfigPage__error_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        connectedCallback() {
            super.connectedCallback();
            void this._load();
        }
        async _load() {
            this._loading = true;
            this._error = null;
            const result = await adminApi.getJson('/admin/api/config');
            this._loading = false;
            if (!result.ok) {
                this._error = `Could not load config (${result.status}).`;
                return;
            }
            this._providers = result.data.providers;
            this._settings = result.data.settings;
        }
        render() {
            return b `
            <h1>Config</h1>

            ${this._loading ? b `<p>Loading…</p>` : A}
            ${this._error ? b `<p role="alert">${this._error}</p>` : A}

            ${!this._loading && !this._error ? b `
                ${this._providersSection()}
                ${this._settings ? this._settingsSection(this._settings) : A}
            ` : A}
        `;
        }
        _providersSection() {
            return b `
            <section class="rl-column rl-gap-s">
                <p class="rl-color-text-muted">
                    The providers configured for this deployment. Client secrets are never
                    shown — only a fingerprint, so you can confirm two environments load the same
                    value. A SAML provider's name leads to its page: what to give the IdP, and its
                    recent sign-in attempts.
                </p>

                ${this._providers.length === 0 ? b `<p>No providers configured.</p>` : b `
                    <table class="admin-table">
                        <thead>
                            <tr>
                                <th>Provider</th>
                                <th>Type</th>
                                <th>Status</th>
                                <th>Client ID</th>
                                <th>Secret fingerprint</th>
                                <th>Tenant</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${this._providers.map(p => this._row(p))}
                        </tbody>
                    </table>
                `}
            </section>
        `;
        }
        _row(p) {
            return b `
            <tr>
                <td>${AdminConfigPage_1._isSaml(p) ? this._samlLink(p.id) : p.id}</td>
                <td>${p.type}</td>
                <td>${this._status(p)}</td>
                <td>${p.clientId || '—'}</td>
                <td>${p.clientSecretFingerprint ? b `<code>${p.clientSecretFingerprint}</code>` : '—'}</td>
                <td>${p.tenant || '—'}</td>
            </tr>
        `;
        }
        // The backend reads a provider's type without regard to case, and this list shows it as the settings
        // spell it, so "SAML" is a SAML provider too.
        static _isSaml(p) {
            return p.type.toLowerCase() === 'saml';
        }
        static _samlPath(id) {
            return `/saml/${encodeURIComponent(id)}`;
        }
        _samlLink(id) {
            return b `
            <a href=${adminHref(AdminConfigPage_1._samlPath(id))} data-provider-id=${id} @click=${this._onSamlLinkClick}>${id}</a>
        `;
        }
        _onSamlLinkClick(e) {
            adminLinkClick(e, AdminConfigPage_1._samlPath(e.currentTarget.dataset.providerId));
        }
        _status(p) {
            if (!p.configured)
                return b `<span class="admin-status admin-status--locked">Not configured</span>`;
            if (!p.registered)
                return b `<span class="admin-status admin-status--locked"
                             title="Has a client id and secret, but its Type isn't a recognized provider or valid OIDC configuration, so it was never wired up.">
                Configured, not active
            </span>`;
            return b `<span class="admin-status">Active</span>`;
        }
        _settingsSection(s) {
            return b `
            <section class="rl-column rl-gap-s">
                <h2>Session &amp; token settings</h2>
                <table class="admin-table">
                    <tbody>
                        <tr><td>JWT issuer</td><td>${s.jwtIssuer || '—'}</td></tr>
                        <tr><td>JWT audience</td><td>${s.jwtAudience || '—'}</td></tr>
                        <tr><td>Access token lifetime</td><td>${s.accessTokenMinutes} min</td></tr>
                        <tr><td>Session idle timeout</td><td>${s.sessionIdleMinutes} min</td></tr>
                        <tr><td>Session absolute cap</td><td>${s.sessionAbsoluteMinutes === null ? 'None' : `${s.sessionAbsoluteMinutes} min`}</td></tr>
                        <tr><td>Rotation grace window</td><td>${s.rotationGraceSeconds} s</td></tr>
                        <tr><td>Enabled flows</td><td>${s.flows}</td></tr>
                        <tr><td>Frontend URL</td><td>${s.frontendUrl || '—'}</td></tr>
                        <tr><td>Backend URL</td><td>${s.backendUrl || '—'}</td></tr>
                        <tr><td>Hash-based callback</td><td>${s.useHashCallback ? 'Yes' : 'No'}</td></tr>
                        <tr><td>Refresh cookie name</td><td><code>${s.refreshCookieName}</code></td></tr>
                        <tr><td>Access token in cookie</td><td>${s.useAccessTokenCookie ? `Yes (${s.accessTokenCookieName})` : 'No — returned in response body'}</td></tr>
                    </tbody>
                </table>
            </section>
        `;
        }
    };
    _AdminConfigPage__providers_accessor_storage = new WeakMap();
    _AdminConfigPage__settings_accessor_storage = new WeakMap();
    _AdminConfigPage__loading_accessor_storage = new WeakMap();
    _AdminConfigPage__error_accessor_storage = new WeakMap();
    __decorate([
        r()
    ], AdminConfigPage.prototype, "_providers", null);
    __decorate([
        r()
    ], AdminConfigPage.prototype, "_settings", null);
    __decorate([
        r()
    ], AdminConfigPage.prototype, "_loading", null);
    __decorate([
        r()
    ], AdminConfigPage.prototype, "_error", null);
    AdminConfigPage = AdminConfigPage_1 = __decorate([
        t$1('admin-config-page')
    ], AdminConfigPage);

    var _AdminSamlPage_providerId_accessor_storage, _AdminSamlPage__page_accessor_storage, _AdminSamlPage__loading_accessor_storage, _AdminSamlPage__error_accessor_storage, _AdminSamlPage__notFound_accessor_storage, _AdminSamlPage__referenceInput_accessor_storage, _AdminSamlPage__found_accessor_storage, _AdminSamlPage__findError_accessor_storage, _AdminSamlPage__working_accessor_storage, _AdminSamlPage__actionError_accessor_storage;
    var AdminSamlPage_1;
    const OUTCOME_LABELS = {
        signed_in: 'Signed in',
        registration: 'Sent to registration',
        restarted: "Restarted from the IdP's dashboard",
        pending: 'Waiting for the IdP',
        unanswered: 'No answer',
        metadata_unavailable: 'IdP metadata unavailable',
        provider_setup_error: 'Setup error',
        provider_denied: 'Refused by the IdP',
        provider_error: 'IdP error',
        state_replayed: 'Request not found',
        csrf_missing: 'Sign-in cookie missing',
        csrf_invalid: 'Sign-in cookie changed',
        email_unverified: 'Address outside the domains',
        token_invalid: 'Unreadable response',
        user_locked: 'Account locked',
    };
    const SIDE_LABELS = {
        sp: 'The app',
        idp: 'The IdP',
        both: 'Both disagree',
        deployment: 'How the app runs',
        neither: 'Neither side',
    };
    /** An attempt's outcome in words, with the failed check of a setup error. */
    function outcomeLabel(outcome, reason) {
        const label = OUTCOME_LABELS[outcome] ?? outcome;
        return reason ? `${label}: ${reason}` : label;
    }
    /**
     * One SAML provider: the values to give the IdP, what the app trusts, and the record of recent
     * sign-in attempts, each refused or unanswered one with the side to fix and what to change. An
     * attempt is found by the reference its error screen showed the customer's IT admin. A provider added
     * here is edited, turned off and on, and deleted here; one from the settings is changed there.
     */
    let AdminSamlPage = AdminSamlPage_1 = class AdminSamlPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminSamlPage_providerId_accessor_storage.set(this, '');
            _AdminSamlPage__page_accessor_storage.set(this, null);
            _AdminSamlPage__loading_accessor_storage.set(this, true);
            _AdminSamlPage__error_accessor_storage.set(this, null);
            _AdminSamlPage__notFound_accessor_storage.set(this, false);
            _AdminSamlPage__referenceInput_accessor_storage.set(this, '');
            _AdminSamlPage__found_accessor_storage.set(this, null);
            _AdminSamlPage__findError_accessor_storage.set(this, null);
            _AdminSamlPage__working_accessor_storage.set(this, false);
            _AdminSamlPage__actionError_accessor_storage.set(this, null);
        }
        get providerId() { return __classPrivateFieldGet(this, _AdminSamlPage_providerId_accessor_storage, "f"); }
        set providerId(value) { __classPrivateFieldSet(this, _AdminSamlPage_providerId_accessor_storage, value, "f"); }
        get _page() { return __classPrivateFieldGet(this, _AdminSamlPage__page_accessor_storage, "f"); }
        set _page(value) { __classPrivateFieldSet(this, _AdminSamlPage__page_accessor_storage, value, "f"); }
        get _loading() { return __classPrivateFieldGet(this, _AdminSamlPage__loading_accessor_storage, "f"); }
        set _loading(value) { __classPrivateFieldSet(this, _AdminSamlPage__loading_accessor_storage, value, "f"); }
        get _error() { return __classPrivateFieldGet(this, _AdminSamlPage__error_accessor_storage, "f"); }
        set _error(value) { __classPrivateFieldSet(this, _AdminSamlPage__error_accessor_storage, value, "f"); }
        get _notFound() { return __classPrivateFieldGet(this, _AdminSamlPage__notFound_accessor_storage, "f"); }
        set _notFound(value) { __classPrivateFieldSet(this, _AdminSamlPage__notFound_accessor_storage, value, "f"); }
        get _referenceInput() { return __classPrivateFieldGet(this, _AdminSamlPage__referenceInput_accessor_storage, "f"); }
        set _referenceInput(value) { __classPrivateFieldSet(this, _AdminSamlPage__referenceInput_accessor_storage, value, "f"); }
        get _found() { return __classPrivateFieldGet(this, _AdminSamlPage__found_accessor_storage, "f"); }
        set _found(value) { __classPrivateFieldSet(this, _AdminSamlPage__found_accessor_storage, value, "f"); }
        get _findError() { return __classPrivateFieldGet(this, _AdminSamlPage__findError_accessor_storage, "f"); }
        set _findError(value) { __classPrivateFieldSet(this, _AdminSamlPage__findError_accessor_storage, value, "f"); }
        get _working() { return __classPrivateFieldGet(this, _AdminSamlPage__working_accessor_storage, "f"); }
        set _working(value) { __classPrivateFieldSet(this, _AdminSamlPage__working_accessor_storage, value, "f"); }
        get _actionError() { return __classPrivateFieldGet(this, _AdminSamlPage__actionError_accessor_storage, "f"); }
        set _actionError(value) { __classPrivateFieldSet(this, _AdminSamlPage__actionError_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        willUpdate(changed) {
            if (changed.has('providerId')) {
                this._page = null;
                this._found = null;
                this._findError = null;
                this._actionError = null;
            }
        }
        updated(changed) {
            if (changed.has('providerId'))
                void this._load();
        }
        async _load() {
            const providerId = this.providerId;
            if (!providerId)
                return;
            this._loading = true;
            this._error = null;
            this._notFound = false;
            const result = await adminApi.getJson(`/admin/api/saml/providers/${encodeURIComponent(providerId)}`);
            if (providerId !== this.providerId)
                return;
            this._loading = false;
            if (!result.ok) {
                if (result.status === 404)
                    this._notFound = true;
                else
                    this._error = `Could not load this provider (${result.status}).`;
                return;
            }
            this._page = result.data;
        }
        async _onFind(e) {
            e.preventDefault();
            const reference = this._referenceInput.trim();
            if (!reference)
                return;
            this._found = null;
            this._findError = null;
            const result = await adminApi.getJson(`/admin/api/saml/providers/${encodeURIComponent(this.providerId)}/attempts/${encodeURIComponent(reference)}`);
            if (result.ok)
                this._found = result.data;
            else
                this._findError = result.status === 404
                    ? `No attempt with reference ${reference} in the record. It may have been pushed out by newer ones.`
                    : `Could not look the reference up (${result.status}).`;
        }
        _onReferenceInput(e) {
            this._referenceInput = e.target.value;
        }
        _backToList(e) {
            adminLinkClick(e, '/saml');
        }
        _onEdit(e) {
            adminLinkClick(e, `/saml/${encodeURIComponent(this.providerId)}/edit`);
        }
        async _onToggle() {
            const page = this._page;
            if (this._working || !page)
                return;
            const action = page.enabled ? 'disable' : 'enable';
            if (page.enabled && !window.confirm(`Turn ${page.name} off? People can't sign in with it until it is on again. Its setup and its record of attempts stay.`))
                return;
            this._working = true;
            this._actionError = null;
            const result = await adminApi.postJson(`/admin/api/saml/providers/${encodeURIComponent(page.id)}/${action}`);
            this._working = false;
            if (result.ok) {
                void this._load();
                return;
            }
            this._actionError = `Could not turn this provider ${page.enabled ? 'off' : 'on'} (${result.status}).`;
        }
        async _onDelete() {
            const page = this._page;
            if (this._working || !page)
                return;
            if (!window.confirm(`Delete ${page.name}? Its setup and its record of attempts go. The accounts made through it stay, and can sign in another way.`))
                return;
            this._working = true;
            this._actionError = null;
            const result = await adminApi.deleteJson(`/admin/api/saml/providers/${encodeURIComponent(page.id)}`);
            this._working = false;
            if (result.ok) {
                adminNavigate('/saml');
                return;
            }
            this._actionError = `Could not delete this provider (${result.status}).`;
        }
        static _formatDate(iso) {
            if (!iso)
                return '—';
            const d = new Date(iso);
            return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
        }
        render() {
            return b `
            <a href=${adminHref('/saml')} @click=${this._backToList}>&larr; SAML</a>
            <h1>SAML: ${this._page?.name ?? this.providerId}</h1>

            ${this._loading ? b `<p>Loading…</p>` : A}
            ${this._notFound ? b `<p>No SAML provider with this id.</p>` : A}
            ${this._error ? b `<p role="alert">${this._error}</p>` : A}
            ${this._page ? this._content(this._page) : A}
        `;
        }
        _content(page) {
            return b `
            ${this._about(page)}

            <section class="rl-column rl-gap-s">
                <h2>Give these to the IdP</h2>
                <dl class="admin-profile">
                    <dt>Entity ID</dt><dd><code>${page.giveToIdp.spEntityId}</code></dd>
                    <dt>Callback URL</dt>
                    <dd>${page.giveToIdp.callbackUrls.map(url => b `<div><code>${url}</code></div>`)}</dd>
                    <dt>SP metadata</dt>
                    <dd>${page.giveToIdp.metadataUrls.map(url => b `<div><code>${url}</code></div>`)}</dd>
                </dl>
            </section>

            <section class="rl-column rl-gap-s">
                <h2>What the app trusts</h2>
                <dl class="admin-profile">
                    <dt>Email domains</dt><dd>${page.emailDomains.join(', ')}</dd>
                </dl>
                ${page.trusted.error ? b `<p role="alert">${page.trusted.error}</p>` : b `
                    <dl class="admin-profile">
                        <dt>IdP entity ID</dt><dd><code>${page.trusted.entityId}</code></dd>
                        <dt>IdP sign-in URL</dt><dd><code>${page.trusted.ssoUrl}</code></dd>
                    </dl>
                    <table class="admin-table">
                        <thead><tr><th>Signing certificate</th><th>Valid from</th><th>Expires</th></tr></thead>
                        <tbody>
                            ${page.trusted.certificates.map(c => b `
                                <tr>
                                    <td><code>${c.thumbprint}</code></td>
                                    <td>${AdminSamlPage_1._formatDate(c.notBefore)}</td>
                                    <td>${AdminSamlPage_1._formatDate(c.notAfter)}</td>
                                </tr>
                            `)}
                        </tbody>
                    </table>
                `}
            </section>

            <section class="rl-column rl-gap-s">
                <h2>Find by reference</h2>
                <p class="rl-color-text-muted">
                    The reference a failed sign-in's error screen shows, which the customer's IT admin can quote.
                </p>
                <form class="admin-search rl-row rl-gap-s" @submit=${this._onFind}>
                    <input
                        type="text"
                        aria-label="Reference"
                        placeholder="Reference"
                        .value=${this._referenceInput}
                        @input=${this._onReferenceInput} />
                    <button type="submit">Find</button>
                </form>
                ${this._findError ? b `<p role="alert">${this._findError}</p>` : A}
                ${this._found ? b `
                    <table class="admin-table admin-saml-found">
                        ${this._attemptsHead()}
                        <tbody>${this._attemptRow(this._found)}</tbody>
                    </table>
                ` : A}
            </section>

            <section class="rl-column rl-gap-s">
                <h2>Recent attempts</h2>
                ${page.recording ? b `
                    <p class="rl-color-text-muted">
                        The last ${page.ringSize} sign-in attempts through this provider, newest first.
                    </p>
                ` : b `
                    <p>This app's stores keep no record of SAML attempts: only the log has them.</p>
                `}
                ${page.counts.length === 0 ? A : b `
                    <ul class="admin-saml-counts rl-row rl-gap-m">
                        ${page.counts.map(c => b `
                            <li><strong>${c.count}</strong> ${outcomeLabel(c.outcome, c.reason)}</li>
                        `)}
                    </ul>
                `}
                ${page.attempts.length === 0 ? b `<p>No attempts recorded yet.</p>` : b `
                    <table class="admin-table">
                        ${this._attemptsHead()}
                        <tbody>${page.attempts.map(a => this._attemptRow(a))}</tbody>
                    </table>
                `}
            </section>
        `;
        }
        /** Where the provider comes from, whether it is on, and what can be done with it here. */
        _about(page) {
            const stored = page.stored;
            return b `
            <section class="rl-column rl-gap-s">
                <dl class="admin-profile">
                    <dt>Id</dt><dd><code>${page.id}</code></dd>
                    <dt>Source</dt><dd>${stored ? 'Added here' : 'The app\'s settings, where it is changed'}</dd>
                    <dt>Sign-in</dt><dd>${page.enabled
            ? b `<span class="admin-status">On</span>`
            : b `<span class="admin-status admin-status--locked">Off</span> — people can't sign in with it`}</dd>
                    ${stored ? b `
                        <dt>Added</dt><dd>${AdminSamlPage_1._formatDate(stored.createdAt)} by ${stored.createdBy}</dd>
                        <dt>Last changed</dt><dd>${AdminSamlPage_1._formatDate(stored.updatedAt)} by ${stored.updatedBy}</dd>
                    ` : A}
                </dl>
                ${stored ? b `
                    <div class="rl-row rl-gap-s">
                        <a class="admin-btn" href=${adminHref(`/saml/${encodeURIComponent(page.id)}/edit`)} @click=${this._onEdit}>Edit</a>
                        <button class="admin-btn ${page.enabled ? 'admin-btn--danger' : ''}" ?disabled=${this._working} @click=${this._onToggle}>
                            ${page.enabled ? 'Turn off' : 'Turn on'}
                        </button>
                        <button class="admin-btn admin-btn--danger" ?disabled=${this._working} @click=${this._onDelete}>Delete</button>
                    </div>
                ` : A}
                ${this._actionError ? b `<p role="alert">${this._actionError}</p>` : A}
            </section>
        `;
        }
        _attemptsHead() {
            return b `
            <thead><tr><th>When</th><th>Outcome</th><th>Side to fix</th><th>What to change</th><th>Reference</th></tr></thead>
        `;
        }
        _attemptRow(a) {
            return b `
            <tr>
                <td>${AdminSamlPage_1._formatDate(a.answeredAt ?? a.startedAt)}</td>
                <td>${outcomeLabel(a.outcome, a.reason)}</td>
                <td>${a.line ? b `<span class="admin-side">${SIDE_LABELS[a.line.side] ?? a.line.side}</span>` : '—'}</td>
                <td>
                    ${a.line ? a.line.text : '—'}
                    ${a.facts ? this._facts(a.facts) : A}
                </td>
                <td><code>${a.reference}</code></td>
            </tr>
        `;
        }
        /** What the IdP sent beside what the app expected, for an admin who wants to see past the line. */
        _facts(f) {
            const rows = [];
            const add = (label, value) => {
                if (value)
                    rows.push([label, value]);
            };
            add('Issuer', f.issuer && f.expectedIssuer && f.issuer !== f.expectedIssuer
                ? `${f.issuer} (the app trusts ${f.expectedIssuer})` : f.issuer);
            add('Audience', f.audiences.length ? f.audiences.join(', ') : null);
            add('Destination', f.destination);
            add('Recipient', f.recipient);
            add('Status', f.status && f.status !== 'Success'
                ? [f.status, f.subStatus, f.statusMessage].filter(Boolean).join(' · ') : null);
            add('Signed', f.signed);
            add('Signing certificate', f.signingCertificate?.thumbprint);
            add('Not before', f.notBefore);
            add('Not on or after', f.notOnOrAfter);
            add('NameID format', f.nameIdFormat);
            add('Attributes', f.attributeNames.length ? f.attributeNames.join(', ') : null);
            add('Address domain', f.emailDomain);
            add('Account', f.userId);
            if (rows.length === 0)
                return A;
            return b `
            <details>
                <summary>What the IdP sent</summary>
                <dl class="admin-profile">
                    ${rows.map(([label, value]) => b `<dt>${label}</dt><dd>${value}</dd>`)}
                </dl>
            </details>
        `;
        }
    };
    _AdminSamlPage_providerId_accessor_storage = new WeakMap();
    _AdminSamlPage__page_accessor_storage = new WeakMap();
    _AdminSamlPage__loading_accessor_storage = new WeakMap();
    _AdminSamlPage__error_accessor_storage = new WeakMap();
    _AdminSamlPage__notFound_accessor_storage = new WeakMap();
    _AdminSamlPage__referenceInput_accessor_storage = new WeakMap();
    _AdminSamlPage__found_accessor_storage = new WeakMap();
    _AdminSamlPage__findError_accessor_storage = new WeakMap();
    _AdminSamlPage__working_accessor_storage = new WeakMap();
    _AdminSamlPage__actionError_accessor_storage = new WeakMap();
    __decorate([
        n({ type: String })
    ], AdminSamlPage.prototype, "providerId", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_page", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_loading", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_error", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_notFound", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_referenceInput", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_found", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_findError", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_working", null);
    __decorate([
        r()
    ], AdminSamlPage.prototype, "_actionError", null);
    AdminSamlPage = AdminSamlPage_1 = __decorate([
        t$1('admin-saml-page')
    ], AdminSamlPage);

    var _AdminSamlListPage__list_accessor_storage, _AdminSamlListPage__error_accessor_storage;
    var AdminSamlListPage_1;
    /** Where a provider's page is, below the area's root. */
    function samlPath(id) {
        return `/saml/${encodeURIComponent(id)}`;
    }
    /**
     * Every SAML provider: those in the app's settings, which are changed there, and those added here, each
     * with its email domains, whether people may sign in with it, and how its last sign-in attempt went.
     */
    let AdminSamlListPage = AdminSamlListPage_1 = class AdminSamlListPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminSamlListPage__list_accessor_storage.set(this, null);
            _AdminSamlListPage__error_accessor_storage.set(this, null);
        }
        get _list() { return __classPrivateFieldGet(this, _AdminSamlListPage__list_accessor_storage, "f"); }
        set _list(value) { __classPrivateFieldSet(this, _AdminSamlListPage__list_accessor_storage, value, "f"); }
        get _error() { return __classPrivateFieldGet(this, _AdminSamlListPage__error_accessor_storage, "f"); }
        set _error(value) { __classPrivateFieldSet(this, _AdminSamlListPage__error_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        connectedCallback() {
            super.connectedCallback();
            void this._load();
        }
        async _load() {
            const result = await adminApi.getJson('/admin/api/saml/providers');
            if (result.ok)
                this._list = result.data;
            else
                this._error = `Could not load the SAML providers (${result.status}).`;
        }
        _onAdd(e) {
            adminLinkClick(e, '/saml-add');
        }
        _onProvider(e) {
            adminLinkClick(e, samlPath(e.currentTarget.dataset.providerId));
        }
        static _formatDate(iso) {
            const d = new Date(iso);
            return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
        }
        render() {
            return b `
            <h1>SAML</h1>
            ${this._error ? b `<p role="alert">${this._error}</p>` : A}
            ${this._list ? this._content(this._list) : this._error ? A : b `<p>Loading…</p>`}
        `;
        }
        _content(list) {
            return b `
            <section class="rl-column rl-gap-s">
                <p class="rl-color-text-muted">
                    The identity providers people sign in with through SAML. Those from the app's settings are
                    changed there. People sign in with any of them by typing their address: its domain picks the
                    provider.
                </p>
                <div class="rl-row rl-gap-m rl-align-center">
                    ${list.canAdd
            ? b `<a class="admin-btn" href=${adminHref('/saml-add')} @click=${this._onAdd}>Add a SAML provider</a>`
            : b `<p class="admin-setup-banner">${list.cannotAddReason}</p>`}
                </div>
            </section>

            ${list.providers.length === 0 ? b `<p>No SAML providers yet.</p>` : b `
                <table class="admin-table">
                    <thead>
                        <tr><th>Provider</th><th>Source</th><th>Email domains</th><th>Sign-in</th><th>Last attempt</th></tr>
                    </thead>
                    <tbody>
                        ${list.providers.map(p => b `
                            <tr>
                                <td>
                                    <a href=${adminHref(samlPath(p.id))} data-provider-id=${p.id} @click=${this._onProvider}>${p.name}</a>
                                    ${p.name !== p.id ? b `<div class="rl-color-text-muted"><code>${p.id}</code></div>` : A}
                                </td>
                                <td>${p.source === 'settings' ? 'Settings' : 'Added here'}</td>
                                <td>${p.emailDomains.join(', ')}</td>
                                <td>${p.enabled
            ? b `<span class="admin-status">On</span>`
            : b `<span class="admin-status admin-status--locked">Off</span>`}</td>
                                <td>${p.lastAttempt
            ? b `${outcomeLabel(p.lastAttempt.outcome, p.lastAttempt.reason)}
                                        <div class="rl-color-text-muted">${AdminSamlListPage_1._formatDate(p.lastAttempt.at)}</div>`
            : '—'}</td>
                            </tr>
                        `)}
                    </tbody>
                </table>
            `}
        `;
        }
    };
    _AdminSamlListPage__list_accessor_storage = new WeakMap();
    _AdminSamlListPage__error_accessor_storage = new WeakMap();
    __decorate([
        r()
    ], AdminSamlListPage.prototype, "_list", null);
    __decorate([
        r()
    ], AdminSamlListPage.prototype, "_error", null);
    AdminSamlListPage = AdminSamlListPage_1 = __decorate([
        t$1('admin-saml-list-page')
    ], AdminSamlListPage);

    var _AdminSamlFormPage_providerId_accessor_storage, _AdminSamlFormPage__fields_accessor_storage, _AdminSamlFormPage__version_accessor_storage, _AdminSamlFormPage__giveToIdp_accessor_storage, _AdminSamlFormPage__canSignRequests_accessor_storage, _AdminSamlFormPage__loadError_accessor_storage, _AdminSamlFormPage__fromSettings_accessor_storage, _AdminSamlFormPage__saving_accessor_storage, _AdminSamlFormPage__errors_accessor_storage, _AdminSamlFormPage__fieldErrors_accessor_storage;
    const EMPTY = {
        id: '',
        name: '',
        enabled: true,
        idpSource: 'metadata',
        metadataUrl: '',
        idpEntityId: '',
        ssoUrl: '',
        idpCertificate: '',
        emailDomains: '',
        nameIdFormat: 'emailAddress',
        signRequests: false,
        forceAuthn: false,
        metadataRefreshIntervalHours: '12',
        httpTimeoutSeconds: '60',
    };
    /** The form's fields from a stored provider, for an edit. */
    function fieldsOf(stored) {
        return {
            id: stored.id,
            name: stored.name,
            enabled: stored.enabled,
            idpSource: stored.metadataUrl ? 'metadata' : 'manual',
            metadataUrl: stored.metadataUrl ?? '',
            idpEntityId: stored.idpEntityId ?? '',
            ssoUrl: stored.ssoUrl ?? '',
            idpCertificate: stored.idpCertificate ?? '',
            emailDomains: stored.emailDomains.join(', '),
            nameIdFormat: stored.nameIdFormat === 'persistent' ? 'persistent' : 'emailAddress',
            signRequests: stored.signRequests,
            forceAuthn: stored.forceAuthn,
            metadataRefreshIntervalHours: String(stored.metadataRefreshIntervalHours),
            httpTimeoutSeconds: String(stored.httpTimeoutSeconds),
        };
    }
    /** The fields of the Advanced section, which opens when one of them is refused. */
    const ADVANCED = ['metadataRefreshIntervalHours', 'httpTimeoutSeconds'];
    /**
     * A number field as the backend reads it: null when empty, which takes its default. Text that isn't
     * the number the field takes is undefined, for the form to refuse: sent, `NaN` would go as `null` and
     * the backend would save its default in place of what was typed.
     */
    function numberOf(value, whole) {
        const trimmed = value.trim();
        if (trimmed === '')
            return null;
        const number = Number(trimmed);
        return Number.isFinite(number) && (!whole || Number.isInteger(number)) ? number : undefined;
    }
    /**
     * Adds a SAML provider, or edits one added here. The values to give the IdP come first, so the admin sets
     * up both sides in one sitting: for a new provider, they follow the id as it is typed. The backend checks
     * a save in full, fetching the IdP's metadata, and each refusal shows by the field it names.
     */
    let AdminSamlFormPage = class AdminSamlFormPage extends i$1 {
        constructor() {
            super(...arguments);
            _AdminSamlFormPage_providerId_accessor_storage.set(this, '');
            _AdminSamlFormPage__fields_accessor_storage.set(this, { ...EMPTY });
            _AdminSamlFormPage__version_accessor_storage.set(this, null);
            _AdminSamlFormPage__giveToIdp_accessor_storage.set(this, null);
            _AdminSamlFormPage__canSignRequests_accessor_storage.set(this, false);
            _AdminSamlFormPage__loadError_accessor_storage.set(this, null);
            _AdminSamlFormPage__fromSettings_accessor_storage.set(this, false);
            _AdminSamlFormPage__saving_accessor_storage.set(this, false);
            _AdminSamlFormPage__errors_accessor_storage.set(this, []);
            _AdminSamlFormPage__fieldErrors_accessor_storage.set(this, {});
        }
        /** The provider to edit; empty to add one. */
        get providerId() { return __classPrivateFieldGet(this, _AdminSamlFormPage_providerId_accessor_storage, "f"); }
        set providerId(value) { __classPrivateFieldSet(this, _AdminSamlFormPage_providerId_accessor_storage, value, "f"); }
        get _fields() { return __classPrivateFieldGet(this, _AdminSamlFormPage__fields_accessor_storage, "f"); }
        set _fields(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__fields_accessor_storage, value, "f"); }
        get _version() { return __classPrivateFieldGet(this, _AdminSamlFormPage__version_accessor_storage, "f"); }
        set _version(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__version_accessor_storage, value, "f"); }
        get _giveToIdp() { return __classPrivateFieldGet(this, _AdminSamlFormPage__giveToIdp_accessor_storage, "f"); }
        set _giveToIdp(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__giveToIdp_accessor_storage, value, "f"); }
        get _canSignRequests() { return __classPrivateFieldGet(this, _AdminSamlFormPage__canSignRequests_accessor_storage, "f"); }
        set _canSignRequests(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__canSignRequests_accessor_storage, value, "f"); }
        get _loadError() { return __classPrivateFieldGet(this, _AdminSamlFormPage__loadError_accessor_storage, "f"); }
        set _loadError(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__loadError_accessor_storage, value, "f"); }
        get _fromSettings() { return __classPrivateFieldGet(this, _AdminSamlFormPage__fromSettings_accessor_storage, "f"); }
        set _fromSettings(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__fromSettings_accessor_storage, value, "f"); }
        get _saving() { return __classPrivateFieldGet(this, _AdminSamlFormPage__saving_accessor_storage, "f"); }
        set _saving(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__saving_accessor_storage, value, "f"); }
        get _errors() { return __classPrivateFieldGet(this, _AdminSamlFormPage__errors_accessor_storage, "f"); }
        set _errors(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__errors_accessor_storage, value, "f"); }
        get _fieldErrors() { return __classPrivateFieldGet(this, _AdminSamlFormPage__fieldErrors_accessor_storage, "f"); }
        set _fieldErrors(value) { __classPrivateFieldSet(this, _AdminSamlFormPage__fieldErrors_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        get _isEdit() {
            return this.providerId !== '';
        }
        updated(changed) {
            if (changed.has('providerId'))
                void this._load();
        }
        async _load() {
            this._loadError = null;
            this._errors = [];
            this._fieldErrors = {};
            if (!this._isEdit) {
                this._fields = { ...EMPTY };
                const result = await adminApi.getJson('/admin/api/saml/providers');
                if (!result.ok) {
                    this._loadError = `Could not load the SAML settings (${result.status}).`;
                    return;
                }
                if (!result.data.canAdd) {
                    this._loadError = result.data.cannotAddReason;
                    return;
                }
                this._giveToIdp = result.data.giveToIdp;
                this._canSignRequests = result.data.canSignRequests;
                return;
            }
            const providerId = this.providerId;
            const result = await adminApi.getJson(`/admin/api/saml/providers/${encodeURIComponent(providerId)}`);
            if (providerId !== this.providerId)
                return;
            if (!result.ok) {
                this._loadError = result.status === 404 ? 'No SAML provider with this id.' : `Could not load this provider (${result.status}).`;
                return;
            }
            if (!result.data.stored) {
                this._fromSettings = true;
                return;
            }
            this._fields = fieldsOf(result.data.stored);
            this._version = result.data.stored.version;
            this._giveToIdp = result.data.giveToIdp;
            this._canSignRequests = result.data.canSignRequests;
        }
        _set(field, value) {
            this._fields = { ...this._fields, [field]: value };
        }
        _onText(e) {
            const input = e.target;
            this._set(input.name, input.value);
        }
        _onCheck(e) {
            const input = e.target;
            this._set(input.name, input.checked);
        }
        _onSource(e) {
            this._set('idpSource', e.target.value);
        }
        _onNameIdFormat(e) {
            this._set('nameIdFormat', e.target.value);
        }
        async _onSubmit(e) {
            e.preventDefault();
            if (this._saving)
                return;
            const f = this._fields;
            const hours = numberOf(f.metadataRefreshIntervalHours, false);
            const seconds = numberOf(f.httpTimeoutSeconds, true);
            const typos = {};
            if (hours === undefined)
                typos.metadataRefreshIntervalHours = ['Metadata refresh interval must be a number of hours, such as 12.'];
            if (seconds === undefined)
                typos.httpTimeoutSeconds = ['HTTP timeout must be a whole number of seconds, such as 60.'];
            if (Object.keys(typos).length > 0) {
                this._fieldErrors = typos;
                this._errors = [`${Object.keys(typos).length === 1 ? 'One field needs' : `${Object.keys(typos).length} fields need`} a change.`];
                return;
            }
            const fromMetadata = f.idpSource === 'metadata';
            const body = {
                id: this._isEdit ? undefined : f.id.trim(),
                name: f.name,
                enabled: f.enabled,
                metadataUrl: fromMetadata ? f.metadataUrl : null,
                idpEntityId: fromMetadata ? null : f.idpEntityId,
                ssoUrl: fromMetadata ? null : f.ssoUrl,
                idpCertificate: fromMetadata ? null : f.idpCertificate,
                emailDomains: f.emailDomains.split(/[\s,;]+/).filter(Boolean),
                nameIdFormat: f.nameIdFormat,
                signRequests: f.signRequests,
                forceAuthn: f.forceAuthn,
                metadataRefreshIntervalHours: hours,
                httpTimeoutSeconds: seconds,
                version: this._version ?? undefined,
            };
            this._saving = true;
            this._errors = [];
            this._fieldErrors = {};
            const result = this._isEdit
                ? await adminApi.sendJson('PUT', `/admin/api/saml/providers/${encodeURIComponent(this.providerId)}`, body)
                : await adminApi.sendJson('POST', '/admin/api/saml/providers', body);
            this._saving = false;
            if (result.ok) {
                adminNavigate(samlPath(result.data.id));
                return;
            }
            this._showRefusal(result.status, result.refusal);
        }
        /** Each refusal by the field it names; one that names none, or a field this form has no place for, at the top. */
        _showRefusal(status, refusal) {
            if (!refusal) {
                this._errors = [`Could not save this provider (${status}).`];
                return;
            }
            const byField = {};
            const general = [];
            for (const error of refusal.errors ?? [{ field: null, message: refusal.message }]) {
                // "Set the metadata URL or the three" names the metadata URL; with the three shown, it goes by the first.
                const field = error.field === 'metadataUrl' && this._fields.idpSource === 'manual' ? 'idpEntityId' : error.field;
                if (field && this._hasField(field))
                    (byField[field] ?? (byField[field] = [])).push(error.message);
                else
                    general.push(error.message);
            }
            this._fieldErrors = byField;
            // The top of the form says what to fix, so the refusals by a field are counted there too.
            const shown = Object.values(byField).flat().length;
            this._errors = [...general, ...(shown > 0 ? [`${shown === 1 ? 'One field needs' : `${shown} fields need`} a change.`] : [])];
        }
        _hasField(field) {
            if (field === 'id')
                return !this._isEdit;
            return field in EMPTY;
        }
        _onCancel(e) {
            adminLinkClick(e, this._isEdit ? samlPath(this.providerId) : '/saml');
        }
        render() {
            const back = this._isEdit ? samlPath(this.providerId) : '/saml';
            return b `
            <a href=${adminHref(back)} @click=${this._onCancel}>&larr; ${this._isEdit ? this.providerId : 'SAML'}</a>
            <h1>${this._isEdit ? `Edit ${this._fields.name || this.providerId}` : 'Add a SAML provider'}</h1>
            ${this._loadError ? b `<p role="alert">${this._loadError}</p>` : A}
            ${this._fromSettings ? b `<p>This provider is in the app's settings, and is changed there.</p>` : A}
            ${this._giveToIdp && !this._loadError && !this._fromSettings ? this._form(this._giveToIdp) : A}
        `;
        }
        _form(give) {
            const f = this._fields;
            // For a new provider the URLs follow the id as it is typed.
            const id = this._isEdit ? this.providerId : f.id.trim();
            const withId = (url) => url.replace(/\{id\}/g, id || '{id}');
            return b `
            <section class="rl-column rl-gap-s">
                <h2>1. Give these to the IdP</h2>
                <p class="rl-color-text-muted">
                    Set up the app at the IdP with these values${this._isEdit ? '' : ', which follow the id you choose below'}.
                    The IdP can also import them from the SP metadata URL, once the provider is saved.
                </p>
                <dl class="admin-profile">
                    <dt>Entity ID</dt><dd><code>${give.spEntityId}</code></dd>
                    <dt>Callback URL</dt><dd>${give.callbackUrls.map(url => b `<div><code>${withId(url)}</code></div>`)}</dd>
                    <dt>SP metadata</dt><dd>${give.metadataUrls.map(url => b `<div><code>${withId(url)}</code></div>`)}</dd>
                </dl>
            </section>

            <form class="admin-form rl-column rl-gap-m rl-width-m" novalidate @submit=${this._onSubmit}>
                <h2>2. The provider</h2>
                ${this._errors.length > 0 ? b `
                    <div class="admin-form__errors" role="alert">
                        ${this._errors.map(error => b `<p>${error}</p>`)}
                    </div>
                ` : A}

                ${this._isEdit ? A : this._text('id', 'Id', 'Lower-case letters, digits and hyphens, such as acme. It is part of the URLs above and never changes.')}
                ${this._text('name', 'Name', 'The name this list shows, such as the customer\'s.')}

                <fieldset class="admin-fieldset rl-column rl-gap-s">
                    <legend>The IdP</legend>
                    <label class="rl-row rl-gap-s rl-align-center">
                        <input type="radio" name="idpSource" value="metadata" .checked=${f.idpSource === 'metadata'} @change=${this._onSource}>
                        From its metadata URL
                    </label>
                    <label class="rl-row rl-gap-s rl-align-center">
                        <input type="radio" name="idpSource" value="manual" .checked=${f.idpSource === 'manual'} @change=${this._onSource}>
                        Typed in, for an IdP without a metadata URL
                    </label>
                    ${f.idpSource === 'metadata'
            ? this._text('metadataUrl', 'Metadata URL', 'The URL the IdP gives for its SAML metadata. It is fetched when you save.')
            : b `
                            ${this._text('idpEntityId', 'IdP entity ID', 'The IdP\'s issuer.')}
                            ${this._text('ssoUrl', 'IdP sign-in URL', 'Where the IdP takes sign-in requests (HTTP-Redirect binding).')}
                            ${this._text('idpCertificate', 'IdP certificate', 'The IdP\'s signing certificate, PEM or the base64 the IdP shows.', true)}
                        `}
                </fieldset>

                ${this._text('emailDomains', 'Email domains', 'The address domains this IdP signs in, separated by commas, such as acme.com. People type their address to sign in, and its domain picks the provider, so a domain belongs to one provider.')}

                ${this._field('nameIdFormat', 'NameID format', b `
                    <select id="saml-form-nameIdFormat" class="admin-select" .value=${f.nameIdFormat} @change=${this._onNameIdFormat}
                        aria-describedby=${this._describedBy('nameIdFormat')}>
                        <option value="emailAddress" ?selected=${f.nameIdFormat === 'emailAddress'}>Email address</option>
                        <option value="persistent" ?selected=${f.nameIdFormat === 'persistent'}>Persistent, with the address in an attribute</option>
                    </select>
                `, 'How the IdP names the person. Most send their email address.')}

                ${this._check('signRequests', 'Sign requests', this._canSignRequests
            ? 'Signs each sign-in request with the app\'s certificate. Only if the IdP asks for it.'
            : 'The app has no signing certificate and key in its settings (AuthStack:Saml), so it can\'t sign requests.', !this._canSignRequests && !f.signRequests)}
                ${this._check('forceAuthn', 'Ask the IdP to sign in again', 'Even when the person has a session there.')}
                ${this._check('enabled', 'On', 'People may sign in with it. Off, it refuses sign-in and isn\'t found by its domain.')}

                <details ?open=${ADVANCED.some(field => this._fieldErrors[field])}>
                    <summary>Advanced</summary>
                    <div class="rl-column rl-gap-m">
                        ${this._text('metadataRefreshIntervalHours', 'Metadata refresh interval, in hours', 'How long the IdP\'s metadata is kept before it is fetched again.')}
                        ${this._text('httpTimeoutSeconds', 'HTTP timeout, in seconds', 'How long a request to the IdP may take.')}
                    </div>
                </details>

                <div class="rl-row rl-gap-m rl-align-center">
                    <button type="submit" class="admin-btn admin-btn--primary" ?disabled=${this._saving}>
                        ${this._saving ? 'Saving…' : this._isEdit ? 'Save changes' : 'Add provider'}
                    </button>
                    <a href=${adminHref(this._isEdit ? samlPath(this.providerId) : '/saml')} @click=${this._onCancel}>Cancel</a>
                </div>
            </form>
        `;
        }
        _describedBy(field) {
            return `saml-form-${field}-hint${this._fieldErrors[field] ? ` saml-form-${field}-error` : ''}`;
        }
        _field(field, label, control, hint) {
            const errors = this._fieldErrors[field];
            return b `
            <div class="admin-field rl-column rl-gap-xs">
                <label for=${`saml-form-${field}`}>${label}</label>
                ${control}
                ${hint ? b `<p class="admin-field__hint" id=${`saml-form-${field}-hint`}>${hint}</p>` : A}
                ${errors ? b `
                    <div class="admin-field__error" id=${`saml-form-${field}-error`}>
                        ${errors.map(error => b `<p>${error}</p>`)}
                    </div>
                ` : A}
            </div>
        `;
        }
        _text(field, label, hint, multiline = false) {
            const value = this._fields[field];
            const invalid = this._fieldErrors[field] ? 'true' : 'false';
            const control = multiline
                ? b `<textarea id=${`saml-form-${field}`} name=${field} class="admin-input" rows="6" .value=${value}
                    aria-invalid=${invalid} aria-describedby=${this._describedBy(field)} @input=${this._onText}></textarea>`
                : b `<input id=${`saml-form-${field}`} name=${field} class="admin-input" type="text" .value=${value}
                    aria-invalid=${invalid} aria-describedby=${this._describedBy(field)} @input=${this._onText}>`;
            return this._field(field, label, control, hint);
        }
        _check(field, label, hint, disabled = false) {
            const errors = this._fieldErrors[field];
            return b `
            <div class="admin-field rl-column rl-gap-xs">
                <label class="rl-row rl-gap-s rl-align-center">
                    <input type="checkbox" id=${`saml-form-${field}`} name=${field} .checked=${this._fields[field]} ?disabled=${disabled}
                        aria-describedby=${this._describedBy(field)} @change=${this._onCheck}>
                    ${label}
                </label>
                <p class="admin-field__hint" id=${`saml-form-${field}-hint`}>${hint}</p>
                ${errors ? b `
                    <div class="admin-field__error" id=${`saml-form-${field}-error`}>
                        ${errors.map(error => b `<p>${error}</p>`)}
                    </div>
                ` : A}
            </div>
        `;
        }
    };
    _AdminSamlFormPage_providerId_accessor_storage = new WeakMap();
    _AdminSamlFormPage__fields_accessor_storage = new WeakMap();
    _AdminSamlFormPage__version_accessor_storage = new WeakMap();
    _AdminSamlFormPage__giveToIdp_accessor_storage = new WeakMap();
    _AdminSamlFormPage__canSignRequests_accessor_storage = new WeakMap();
    _AdminSamlFormPage__loadError_accessor_storage = new WeakMap();
    _AdminSamlFormPage__fromSettings_accessor_storage = new WeakMap();
    _AdminSamlFormPage__saving_accessor_storage = new WeakMap();
    _AdminSamlFormPage__errors_accessor_storage = new WeakMap();
    _AdminSamlFormPage__fieldErrors_accessor_storage = new WeakMap();
    __decorate([
        n({ type: String })
    ], AdminSamlFormPage.prototype, "providerId", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_fields", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_version", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_giveToIdp", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_canSignRequests", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_loadError", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_fromSettings", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_saving", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_errors", null);
    __decorate([
        r()
    ], AdminSamlFormPage.prototype, "_fieldErrors", null);
    AdminSamlFormPage = __decorate([
        t$1('admin-saml-form-page')
    ], AdminSamlFormPage);

    var _AdminApp_version_accessor_storage, _AdminApp_frontendUrl_accessor_storage, _AdminApp__view_accessor_storage, _AdminApp__self_accessor_storage, _AdminApp__route_accessor_storage;
    // Where "Go to sign-in" leads when the page was served without the app's address: the origin's root,
    // which is the app when the app and the backend share an origin, and where the library's own
    // `signedOut` default puts the sign-in. The API prefix, which this link used to point at, is not a page.
    const FALLBACK_SIGN_IN_URL = '/';
    // Circle-half — a generic light/dark glyph, not a brand mark, so currentColor is fine here.
    const THEME_ICON = b `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" fill="currentColor" viewBox="0 0 256 256" aria-hidden="true" focusable="false"><path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm8,16.37a86.4,86.4,0,0,1,16,3V212.67a86.4,86.4,0,0,1-16,3Zm32,9.26a87.81,87.81,0,0,1,16,10.54V195.83a87.81,87.81,0,0,1-16,10.54ZM40,128a88.11,88.11,0,0,1,80-87.63V215.63A88.11,88.11,0,0,1,40,128Zm160,50.54V77.46a87.82,87.82,0,0,1,0,101.08Z"></path></svg>`;
    const DASHBOARD_ICON = b `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/>
    <rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/>
    <rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/>
    <rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>
</svg>`;
    const USERS_ICON = b `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <circle cx="9" cy="8" r="3.25"/>
    <path d="M3.5 20c0-3.2 2.5-5.5 5.5-5.5s5.5 2.3 5.5 5.5"/>
    <circle cx="17" cy="8.5" r="2.5"/>
    <path d="M15.5 14.5c2.6 .3 4.5 2.4 4.5 5.5"/>
</svg>`;
    const CONFIG_ICON = b `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true" focusable="false">
    <line x1="4" y1="6" x2="20" y2="6"/>
    <line x1="4" y1="12" x2="20" y2="12"/>
    <line x1="4" y1="18" x2="20" y2="18"/>
    <circle cx="9" cy="6" r="2.25" fill="currentColor" stroke="none"/>
    <circle cx="15" cy="12" r="2.25" fill="currentColor" stroke="none"/>
    <circle cx="7" cy="18" r="2.25" fill="currentColor" stroke="none"/>
</svg>`;
    // A key: the single sign-on providers. Drawn like the other nav icons.
    const SAML_ICON = b `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
    <circle cx="7.5" cy="15.5" r="4.5"/>
    <path d="m10.7 12.3 9.8-9.8"/>
    <path d="m16 7 3 3"/>
    <path d="m19 4 2 2"/>
</svg>`;
    const SAML_PAGES = ['saml-list', 'saml-add', 'saml', 'saml-edit'];
    exports.AdminApp = class AdminApp extends i$1 {
        constructor() {
            super(...arguments);
            _AdminApp_version_accessor_storage.set(this, '');
            _AdminApp_frontendUrl_accessor_storage.set(this, '');
            _AdminApp__view_accessor_storage.set(this, { kind: 'loading' });
            _AdminApp__self_accessor_storage.set(this, null);
            _AdminApp__route_accessor_storage.set(this, { page: 'dashboard' });
            this._onPopState = () => { this._route = parseRoute(); };
        }
        // Filled in from the page's own %ADMIN_VERSION% substitution — see index.html — the same
        // string already used to cache-bust the asset URLs, just also shown to a human here.
        get version() { return __classPrivateFieldGet(this, _AdminApp_version_accessor_storage, "f"); }
        set version(value) { __classPrivateFieldSet(this, _AdminApp_version_accessor_storage, value, "f"); }
        // The app's own address (FrontendUrl, or BackendUrl when that is empty), filled in by the backend
        // with the page. A page with no session cannot ask for it: the config that holds it sits behind
        // the admin check. Empty when neither is set.
        get frontendUrl() { return __classPrivateFieldGet(this, _AdminApp_frontendUrl_accessor_storage, "f"); }
        set frontendUrl(value) { __classPrivateFieldSet(this, _AdminApp_frontendUrl_accessor_storage, value, "f"); }
        get _view() { return __classPrivateFieldGet(this, _AdminApp__view_accessor_storage, "f"); }
        set _view(value) { __classPrivateFieldSet(this, _AdminApp__view_accessor_storage, value, "f"); }
        get _self() { return __classPrivateFieldGet(this, _AdminApp__self_accessor_storage, "f"); }
        set _self(value) { __classPrivateFieldSet(this, _AdminApp__self_accessor_storage, value, "f"); }
        get _route() { return __classPrivateFieldGet(this, _AdminApp__route_accessor_storage, "f"); }
        set _route(value) { __classPrivateFieldSet(this, _AdminApp__route_accessor_storage, value, "f"); }
        createRenderRoot() {
            return this;
        }
        connectedCallback() {
            super.connectedCallback();
            initTheme();
            adminApi.init();
            this._route = parseRoute();
            window.addEventListener('popstate', this._onPopState);
            void this._boot();
        }
        disconnectedCallback() {
            super.disconnectedCallback();
            window.removeEventListener('popstate', this._onPopState);
        }
        async _boot() {
            if (!await adminApi.refresh()) {
                this._view = { kind: 'sign-in-required' };
                return;
            }
            const result = await adminApi.getJson('/admin/api/self');
            if (!result.ok) {
                this._view = result.status === 403
                    ? { kind: 'forbidden' }
                    : { kind: 'sign-in-required' };
                return;
            }
            this._self = result.data;
            this._view = { kind: 'allowed' };
        }
        render() {
            const view = this._view;
            return b `
            ${this._header()}
            ${view.kind === 'loading' ? b `<main class="admin-main"><p>Loading…</p></main>` : A}
            ${view.kind === 'sign-in-required' ? b `
                <main class="admin-main">
                    <p>Sign in to the app first, then reopen this page.</p>
                    <a href=${this.frontendUrl || FALLBACK_SIGN_IN_URL}>Go to sign-in</a>
                </main>
            ` : A}
            ${view.kind === 'forbidden' ? b `
                <main class="admin-main">
                    <p>You're signed in, but this account doesn't have access to the admin area.</p>
                </main>
            ` : A}
            ${view.kind === 'allowed' ? b `
                <div class="admin-shell rl-row rl-nowrap rl-align-stretch">
                    ${this._sidebar()}
                    <main class="admin-main rl-width-fill rl-scroll">
                        ${this._page()}
                    </main>
                </div>
            ` : A}
        `;
        }
        _header() {
            return b `
            <header class="admin-topbar rl-row rl-justify-between rl-align-center">
                <div class="admin-topbar__brand rl-row rl-gap-m rl-align-center">
                    ${AUTHSTACK_MARK}
                    <span class="admin-topbar__name">AuthStack</span>
                    <span class="admin-topbar__label">ADMIN</span>
                </div>
                <div class="rl-row rl-gap-m rl-align-center">
                    ${this._self ? b `<span class="admin-topbar__user">${this._self.name || this._self.email}</span>` : A}
                    <button class="admin-theme-btn" @click=${toggleTheme} aria-label="Toggle theme">
                        ${THEME_ICON}
                    </button>
                </div>
            </header>
        `;
        }
        _sidebar() {
            // The version sits beside the nav, not inside it — it is not one of its links, so it
            // stays out of the "Admin sections" landmark.
            return b `
            <div class="admin-sidebar rl-column rl-gap-xs">
                <nav aria-label="Admin sections" class="rl-column rl-gap-xs">
                    ${this._link('/', 'Dashboard', DASHBOARD_ICON, this._route.page === 'dashboard')}
                    ${this._link('/users', 'Users', USERS_ICON, this._route.page === 'users' || this._route.page === 'user')}
                    ${this._link('/saml', 'SAML', SAML_ICON, SAML_PAGES.includes(this._route.page))}
                    ${this._link('/config', 'Config', CONFIG_ICON, this._route.page === 'config')}
                </nav>
                <span class="admin-sidebar-version" title="AuthStack version">(${this.version})</span>
            </div>
        `;
        }
        _link(href, label, icon, active) {
            return b `
            <a href=${adminHref(href)}
               class=${e({ 'admin-nav-link': true, 'admin-nav-link--active': active })}
               @click=${(e) => adminLinkClick(e, href)}>
                <span class="admin-nav-link__icon">${icon}</span>
                <span class="admin-nav-link__label">${label}</span>
            </a>
        `;
        }
        _page() {
            if (this._route.page === 'user')
                return b `<admin-user-detail-page .userId=${this._route.userId}></admin-user-detail-page>`;
            if (this._route.page === 'users')
                return b `<admin-users-page></admin-users-page>`;
            if (this._route.page === 'config')
                return b `<admin-config-page></admin-config-page>`;
            if (this._route.page === 'saml-list')
                return b `<admin-saml-list-page></admin-saml-list-page>`;
            if (this._route.page === 'saml-add')
                return b `<admin-saml-form-page></admin-saml-form-page>`;
            if (this._route.page === 'saml-edit')
                return b `<admin-saml-form-page .providerId=${this._route.providerId}></admin-saml-form-page>`;
            if (this._route.page === 'saml')
                return b `<admin-saml-page .providerId=${this._route.providerId}></admin-saml-page>`;
            return b `<admin-dashboard-page></admin-dashboard-page>`;
        }
    };
    _AdminApp_version_accessor_storage = new WeakMap();
    _AdminApp_frontendUrl_accessor_storage = new WeakMap();
    _AdminApp__view_accessor_storage = new WeakMap();
    _AdminApp__self_accessor_storage = new WeakMap();
    _AdminApp__route_accessor_storage = new WeakMap();
    __decorate([
        n({ type: String })
    ], exports.AdminApp.prototype, "version", null);
    __decorate([
        n({ type: String, attribute: 'frontend-url' })
    ], exports.AdminApp.prototype, "frontendUrl", null);
    __decorate([
        r()
    ], exports.AdminApp.prototype, "_view", null);
    __decorate([
        r()
    ], exports.AdminApp.prototype, "_self", null);
    __decorate([
        r()
    ], exports.AdminApp.prototype, "_route", null);
    exports.AdminApp = __decorate([
        t$1('admin-app')
    ], exports.AdminApp);

    return exports;

})({});
//# sourceMappingURL=admin.js.map
