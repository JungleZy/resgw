'use strict';
'require view';
'require form';
'require fs';
'require poll';
'require rpc';
'require ui';

function domain(s) {
	return s.length <= 253 && !/^[\d.]+$/.test(s) && s.split('.').every(function(label) {
		return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label);
	});
}

function ipv4(s) {
	const parts = s.split('.');
	return parts.length === 4 && parts.every(function(octet) {
		return /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) < 256;
	});
}

function validRule(s) {
	if (/^[+*]\./.test(s))
		return domain(s.slice(2));
	const parts = s.split('/');
	return domain(s) || (ipv4(parts[0]) && (parts.length === 1 ||
		(parts.length === 2 && /^([1-9]|[12]\d|3[0-2])$/.test(parts[1]))));
}

const executable = '/usr/lib/resgw/resgw-config';
const symbols = {
	gateway: 'M3 13h18v7H3zM6 13V7m12 6V7M9 17h.01M6 17h.01M14 17h4M9 6q3-3 6 0m-4 3q1-1 2 0',
	activity: 'M2 12h5l3-8 4 16 3-8h5',
	globe: 'M2 12h20M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20M12 2q-9 10 0 20 9-10 0-20',
	devices: 'M15 16H3V4h18v5M6 20h7m-3-4v4M16 11h6v10h-6z',
	check: 'M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM8 12l3 3 5-6',
	blocked: 'M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M6 6l12 12',
	via: 'M7 6h10a4 4 0 1 1 0 8H8a3 3 0 1 0 0 6h9M14 17l3 3-3 3M7 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
	refresh: 'M20 4v6h-6m6 0a8 8 0 1 0-1 7',
	search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',
	settings: 'M3 7h3m6 0h9M3 17h9m6 0h3M12 7a3 3 0 1 1-6 0 3 3 0 1 1 6 0M18 17a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
	back: 'M20 12H4m7-7-7 7 7 7',
	phone: 'M8 2h8q2 0 2 2v16q0 2-2 2H8q-2 0-2-2V4q0-2 2-2M11 18h2',
	tablet: 'M6 2h12q2 0 2 2v16q0 2-2 2H6q-2 0-2-2V4q0-2 2-2M12 18h.01',
	client: 'M12 14v3M8 20h8M3 4h18v10H3zM5 8h.01M8 8h.01',
	pencil: 'm14 5 5 5m-15 5L16 3q1-1 2 0l3 3q1 1 0 2L9 20l-6 1z',
	plus: 'M12 5v14M5 12h14',
	link: 'm10 13 4-4M7 11l-2 2a4 4 0 0 0 6 6l3-3M17 13l2-2a4 4 0 1 0-6-6l-3 3',
	box: 'M4 4h16v16H4zM9 9h6v6H9zM8 1v3m8-3v3M8 20v3m8-3v3M1 8h3m-3 8h3m16-8h3m-3 8h3',
	screen: 'M3 4h18v13H3zM8 21h8M12 17v4'
};

function icon(name) {
	const ns = 'http://www.w3.org/2000/svg';
	const svg = document.createElementNS(ns, 'svg');
	for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: 18, height: 18, fill: 'none',
		stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': true }))
		svg.setAttribute(k, v);
	const path = document.createElementNS(ns, 'path');
	path.setAttribute('d', symbols[name]);
	svg.appendChild(path);
	return svg;
}

// 主机名、错误和节点等运行时文本只作纯文本插入。
function block(cls, value, tag) {
	const node = E(tag || 'div', { 'class': cls });
	if (value != null) node.textContent = value;
	return node;
}

function badge(value, tone) {
	return block('rg-badge rg-' + tone, value, 'span');
}

// 只过滤显示，不改变 LuCI 表单的值、顺序或待应用的规则。
function filterWhitelist(settings) {
	const list = settings.querySelector('[data-name="bypass"] .cbi-dynlist');
	if (!list || list.classList.contains('rg-rules')) return;
	list.classList.add('rg-rules');
	const tools = block('rg-rule-tools');
	const query = block('rg-query');
	const search = E('input', { type:'search', autocomplete:'off', placeholder:'搜索域名或 IP', 'aria-label':'搜索直连白名单' });
	query.append(icon('search'), search);
	const count = E('span', { 'class':'rg-sub', role:'status' });
	const empty = block('rg-rule-empty', '没有匹配的规则');
	tools.append(query, count);
	list.before(tools);
	list.after(empty);
	function apply() {
		const needle = search.value.trim().toLowerCase();
		const items = list.querySelectorAll('.item');
		let visible = 0;
		for (const item of items) {
			const value = item.querySelector('input[type="hidden"]')?.value || item.textContent;
			item.hidden = !value.toLowerCase().includes(needle);
			if (!item.hidden) visible++;
		}
		empty.hidden = !needle || visible > 0;
		count.textContent = needle ? '匹配 ' + visible + ' / ' + items.length + ' 条' : '共 ' + items.length + ' 条规则';
	}
	search.addEventListener('input', () => { list.scrollTop = 0; apply(); });
	search.addEventListener('keydown', event => {
		if (event.key === 'Enter') event.preventDefault();
	});
	new MutationObserver(apply).observe(list, { childList:true });
	apply();
}

function expected(info) {
	if (info.path === 'ViaAirport' && info.via === true)
		return '机场双跳';
	if (info.via === false)
		return '不可用';
	return null;
}

function renderPath(info, device, saved, active) {
	const box = block('rg-route');
	function line(title, tone, detail) {
		const row = block('rg-route-line');
		row.append(badge(title, tone));
		if (detail) row.append(block('rg-sub', detail, 'span'));
		box.append(row);
		return box;
	}
	if (active && !saved)
		return line('取消未生效', 'warn', '请重载网关');
	if (!active) {
		if (saved && info.enabled) return line('接管未生效', 'warn', '请检查网关');
		if (!device.presence) return line('未发现', 'muted', '保留配置');
		if (info.openclash.lan) return line('OpenClash', 'normal', '规则分流');
		return info.openclash.enabled ? line('规则未就绪', 'warn', '检查 OpenClash') : line('原宽带', 'muted', '未接管');
	}
	const state = info.routes[device.mac] || {};
	if (info.blocked?.includes(device.mac)) return line('已阻断', 'warn', state.error || '请检查住宅首跳');
	if (state.error) return line('未就绪', 'warn', state.error);
	if (!info.guarded || !info.capturing || !state.running || info.error)
		return line(info.guarded ? '保护中' : '未受保护', 'warn', '接管未就绪');
	function withPool(row) {
		const pool = state.pool;
		if (pool && Number.isInteger(pool.via))
			row.append(block('rg-sub', '双跳 TCP 待用连接　' + pool.via));
		return row;
	}
	const paths = device.flows;
	if (paths) {
		for (const [key, title, tone] of [['via', state.transit==='VPS'?'VPS 双跳':'OpenClash 双跳', 'blue'],
			['direct', '白名单直连', 'plain'], ['unknown', '未知路径', 'warn']]) {
			if (paths[key]) line(title, tone, paths[key] + ' 条连接');
		}
		if (box.childNodes.length) return withPool(box);
	}
	if (device.ambiguous) return line('地址冲突', 'warn', '无法区分连接');
	if (!device.presence) return line('未发现设备', 'muted', '保留放行');
	if (!device.ip) return line('等待地址', 'muted', '保留放行');
	if (!paths) return line('状态未知', 'warn', '无法读取连接');
	const next = expected(state);
	if (next === '不可用') return withPool(line('住宅不可用', 'warn', '暂无活动连接'));
	return withPool(line('空闲', 'muted', next ? '预计' + next : '正在检测路径'));
}

const saveGateway = rpc.declare({ object: 'resgw', method:'settings', params:['data'] });
const deviceCalls = {};
deviceCalls.note = rpc.declare({ object: 'resgw', method: 'note', params: ['mac', 'note', 'kind'] });
for (const action of ['allow', 'revoke', 'remove', 'save'])
	deviceCalls[action] = rpc.declare({
		object: 'resgw', method: action,
		params: action === 'save' ? ['mac','protocol','server','port','username','password','udp','keep'] : ['mac']
	});

function displayName(d) {
	return d.display || d.name || ('设备 ' + d.mac.slice(-5).replace(':', '').toUpperCase());
}

function online(d) {
	return d.presence === 'online' || !!(d.flows && Object.values(d.flows).some(v => v > 0));
}

function deviceIcon(kind) {
	if (kind === '电脑') return 'screen';
	if (kind === '手机') return 'phone';
	if (kind === '平板') return 'tablet';
	if (kind === '路由器') return 'gateway';
	if (kind === '电视') return 'client';
	if (['苹果设备','安卓设备'].includes(kind)) return 'devices';
	return kind ? 'box' : 'link';
}

function editNote(d, info, done) {
	const editor = block('rg-editor');
	const who = block('rg-edit-who');
	const id = block('rg-label');
	id.append(block('rg-host', displayName(d)), block('rg-sub', '原主机名　' + (d.name || '未提供')));
	who.append(id, block('rg-sub rg-mac', d.mac.toUpperCase()));
	const name = E('input', { type: 'text', name: 'note', placeholder: '留空使用原主机名', autocomplete: 'off' });
	name.value = d.note || '';
	const type = E('select', { name: 'kind' });
	type.append(E('option', { value: '' }, d.inferred ? '自动识别（' + d.inferred + '）' : '自动识别'));
	for (const kind of info.note_types) {
		const option = block('', kind, 'option');
		option.value = kind;
		type.append(option);
	}
	type.value = d.kind || '';
	function field(title, control) {
		const row = block('rg-field', null, 'label');
		row.append(block('rg-caption', title, 'span'), control);
		return row;
	}
	const hint = block('rg-sub', '按 MAC 地址保存，最多 48 个字符。重名时显示设备类型。修改备注不影响代理或放行状态。');
	const error = E('div', { 'class': 'rg-editor-error', role: 'alert' });
	const actions = block('rg-editor-actions');
	const clear = E('button', { type:'button', 'class':'rg-btn rg-revoke' }, '清除备注和类型');
	const cancel = E('button', { type:'button', 'class':'rg-btn' }, '取消');
	const save = E('button', { type:'button', 'class':'rg-btn rg-allow' }, '保存备注');
	if (d.note || d.kind) actions.append(clear);
	actions.append(cancel, save);
	editor.append(who, field('备注名称', name), field('设备类型', type), hint, error, actions);
	async function submit(reset) {
		if (save.disabled) return;
		const note = reset ? '' : name.value.trim();
		const kind = reset ? '' : type.value;
		if (Array.from(note).length > 48) {
			error.textContent = '设备备注最多 48 个字符';
			name.focus();
			return;
		}
		error.textContent = '';
		const controls = [clear, cancel, save, name, type];
		controls.forEach(el => el.disabled = true);
		try {
			const result = await deviceCalls.note(d.mac, note, kind);
			if (!result.ok) {
				error.textContent = result.error || '未能保存设备备注，请重试。';
				return;
			}
			ui.hideModal();
			await done(!note && !kind);
		} catch (e) {
			error.textContent = '未确认保存结果，请刷新设备列表后核对。';
		} finally {
			controls.forEach(el => el.disabled = false);
		}
	}
	name.addEventListener('keydown', e => {
		if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); submit(false); }
	});
	clear.addEventListener('click', () => submit(true));
	cancel.addEventListener('click', () => ui.hideModal());
	save.addEventListener('click', () => submit(false));
	ui.showModal('设备备注', [editor]);
	name.focus();
}

function editProxy(d, info, done) {
	const p = info.configured[d.mac];
	const active = info.approved.includes(d.mac);
	const wrap = block('rg-editor');
	const who = block('rg-edit-who');
	who.append(block('rg-host', displayName(d)),block('rg-sub',d.mac.toUpperCase()));
	wrap.append(who);
	function field(label, input) {
		const group = block('rg-field', null, 'label');
		group.append(block('rg-caption', label, 'span'), input);
		wrap.append(group);
		return group;
	}
	function toggle(label, checked) {
		const control = E('input', { type: 'checkbox' });
		control.checked = !!checked;
		const group = block('rg-toggle', null, 'label');
		group.append(control, block('', label, 'span'));
		wrap.append(group);
		return control;
	}
	const proto = E('select', { name:'protocol' }, [
		E('option',{ value:'socks5' },'SOCKS5'), E('option',{ value:'http' },'HTTP CONNECT'), E('option',{ value:'https' },'HTTPS CONNECT') ]);
	proto.value = p?.protocol || 'socks5';
	const server = E('input',{ name:'server', type:'text', placeholder:'域名或 IPv4 地址', autocomplete:'off', maxlength:253 });
	server.value = p?.server || '';
	const port = E('input',{ name:'port', type:'number', min:1,max:65535, placeholder:'1080' });
	port.value = p?.port || '';
	field('代理协议',proto);
	field('服务器', server);
	field('端口',port);
	const keep = p?.auth ? toggle('保留原账号和密码', true) : null;
	const user = E('input',{ name:'proxyuser', type:'text', autocomplete:'off', placeholder:'免认证可留空' });
	const pass = E('input',{ name:'proxypass', type:'password', autocomplete:'new-password', placeholder:'免认证可留空' });
	const auth = [field('用户名',user), field('密码',pass)];
	const udp = toggle('启用 UDP 转发（住宅和所用首跳均需支持）', p?.udp);
	const hint = block('rg-sub', active ? '保存后这台设备会重新连接。其他设备的代理设置保持不变。' : '放行后经专用首跳连接本机住宅代理。首跳未就绪时将阻断外网。');
	const error = block('rg-editor-error');
	const buttons = block('rg-editor-actions');
	const cancel = E('button',{ type:'button', 'class':'rg-btn' }, '取消');
	const save = E('button',{ type:'button', 'class':'rg-btn' + (active ? ' rg-allow' : '') }, '保存');
	const both = E('button',{ type:'button', 'class':'rg-btn rg-allow' }, '保存并放行');
	buttons.append(cancel, save);
	if (!active && info.enabled && !info.offload && !info.openclash.conflict.length) buttons.append(both);
	if (p && !active && !info.active.includes(d.mac)) {
		const del = E('button', { type:'button', 'class':'rg-btn rg-revoke' }, '清除配置');
		del.addEventListener('click', () => {
			if (window.confirm('清除这台设备保存的住宅代理？')) submit('remove');
		});
		buttons.prepend(del);
	}
	wrap.append(hint, error, buttons);
	function sync() {
		auth.forEach(group => group.hidden = !!keep?.checked);
		udp.parentElement.hidden = proto.value !== 'socks5';
	}
	[keep, proto].forEach(control => control?.addEventListener('change', sync));
	sync();
	async function submit(action) {
		error.textContent = '';
		if (action !== 'remove') {
			if (!domain(server.value.trim()) && !ipv4(server.value.trim())) {
				error.textContent = '请输入住宅代理的服务器域名或 IPv4 地址。';
				return;
			}
			if (!/^\d+$/.test(port.value) || port.value < 1 || port.value > 65535) {
				error.textContent = '端口应为 1 到 65535 之间的整数。';
				return;
			}
			if (!keep?.checked && !!user.value !== !!pass.value) {
				error.textContent = '用户名和密码需要同时填写或同时留空。';
				return;
			}
		}
		const lock = value => buttons.querySelectorAll('button').forEach(b => b.disabled = value);
		lock(true);
		try {
			const result = action === 'remove' ? await deviceCalls.remove(d.mac)
				: await deviceCalls.save(d.mac, proto.value, server.value.trim(), port.value,
					keep?.checked ? '' : user.value, keep?.checked ? '' : pass.value,
					udp.checked ? '1':'0', !!keep?.checked);
			if (!result.ok) { error.textContent = result.error || '未能保存，检查配置后重试。'; return; }
			pass.value = '';
			ui.hideModal();
			await done(action);
		} catch (e) {
			error.textContent = '操作结果未确认，请刷新后核对。若权限已变更，请重新登录。';
		} finally { lock(false); }
	}
	cancel.addEventListener('click', () => ui.hideModal());
	save.addEventListener('click', () => submit('save'));
	both.addEventListener('click', () => submit('both'));
	ui.showModal('设备住宅代理', [wrap]);
}

const hopCalls = {};
for (const action of ['list','save','switch','test','remove'])
	hopCalls[action] = rpc.declare({object:'resgw',method:'hop_'+action,params:['data']});

// 节点操作和共用设置表单独立，切换不会把尚未保存的白名单一起应用。
function hopPanel(checks) {
	const root=block('rg-hops'), head=block('rn-head'), summary=block('rn-status'), rows=block('rn-rows');
	const feedback=E('div',{class:'rn-message',role:'status'});
	const results=block('rn-results');
	let model, loading=false, busy=false, activeTest=null, lastStamp='', stale=false;
	const sessions=new Map();
	const readonly=checks.readonly;
	const btn=(label,fn,cls='')=>{
		const node=E('button',{type:'button',class:'rg-btn '+cls},label);
		node.addEventListener('click',fn);
		return node;
	};
	const refresh=btn('刷新',()=>Promise.all([load(true),checks.refresh?.()]));
	const add=btn('添加 VPS',()=>edit(null),'rg-allow');
	const heading=block('rn-heading');
	heading.append(block('rn-title','住宅专用首跳'),block('rg-sub','仅影响已放行设备。普通设备继续使用 OpenClash 原有分流。'));
	head.append(heading,refresh);
	if(!readonly) head.append(add);
	root.append(head,summary,feedback,rows,results);
	const say=(msg,error=false)=>{
		feedback.textContent=msg||'';
		feedback.classList.toggle('rg-failed',error);
	};
	function blockUI(value){
		busy=value;
		for(const b of root.querySelectorAll('button:not(.rn-stop),select')) b.disabled=value;
	}
	async function request(op,data={}){
		const v=await hopCalls[op](JSON.stringify(data));
		if(!v?.ok) throw new Error(v?.error||'操作未完成，请重新登录或检查权限。');
		return v;
	}
	const protocol=n=>n.kind==='ss'?'Shadowsocks':n.kind==='trojan'?'Trojan':n.kind||'OpenClash';
	const endpoint=n=>n.server&&n.port?n.server+':'+n.port:'127.0.0.1:17891';
	const title=n=>n.name||'OpenClash';
	function paintStatus(){
		if(!model)return;
		const n=model.nodes.find(n=>n.id===model.active),info=checks.info;
		if(!n)return;
		const routes=Object.values(info?.routes||{});
		const failed=info?.blocked?.length||info?.error||info?.first_hop?.error||(!n.id&&!model.origin_ready);
		const level=stale||checks.statusStale||!info?'状态待刷新':failed?'请检查':!info.enabled?'网关已关闭':info.waiting?'等待放行':
			routes.some(r=>r.via===false||!r.running)?'链路异常':
			routes.length&&routes.every(r=>r.hop_loaded&&r.path==='ViaAirport'&&r.via===true&&r.transit===(n.id?'VPS':'OpenClash'))&&info.guarded&&info.capturing?'双跳正常':'核验中';
		const pair=(label,value)=>{
			const p=block('rn-stat');
			p.append(block('rg-sub',label),block('rn-value',value));
			return p;
		};
		const state=pair('运行状态',level);
		state.lastChild.classList.add(level==='双跳正常'?'rn-ok':failed||level==='链路异常'?'rg-failed':'rg-sub');
		summary.replaceChildren(pair('当前节点',title(n)),state,
			pair('首跳来源',n.id?'住宅专用 VPS':'OpenClash · '+model.group),
			pair('已放行 / 已阻断',(info?.approved?.length??'—')+' / '+(info?.blocked?.length??'—')));
	}
	function draw(){
		paintStatus();
		const frag=document.createDocumentFragment();
		const order=[...model.nodes].sort((a,b)=>Number(b.id===model.active)-Number(a.id===model.active));
		for(const n of order){
			const on=n.id===model.active, row=block('rn-node'+(on?' rn-selected':''));
			const identity=block('rn-node-name'), label=block('rn-name');
			label.append(block('rn-value',title(n)));
			if(on)label.append(badge('使用中','ok'));
			if(!n.id)label.append(badge('原始入口','neutral'));
			identity.append(label,block('rn-endpoint',endpoint(n)));
			const transport=block('rn-transport');
			transport.append(block('rn-protocol',protocol(n)+' · '+(n.udp?(n.uot?'UDP over TCP':'TCP + UDP'):'TCP')),
				block('rg-sub',n.cipher||n.sni||'由 OpenClash 管理'));
			const last=sessions.get(n.id);
			const metric=block('rn-metric');
			metric.append(block('rn-value',last?.values.length?medianText(last.values):'未测试'),block('rg-sub',last?shortText(last):'HTTPS 首字节'));
			const tools=block('rn-actions');
			if(!readonly){
				tools.append(btn('测速',()=>start(n,1)),btn('稳定性',()=>stability(n)));
				if(n.id||['ss','trojan'].includes(n.kind))tools.append(btn('编辑',()=>edit(n)));
				if(!on)tools.append(btn('切换',()=>confirmAction(n,'switch'),'rg-allow'));
				if(!on&&n.id)tools.append(btn('删除',()=>confirmAction(n,'remove'),'rg-revoke'));
			}
			row.append(identity,transport,metric,tools);
			if(!n.id&&model.origin_error)row.append(block('rn-error rg-failed',model.origin_error));
			frag.append(row);
		}
		rows.replaceChildren(frag);
		if(busy)blockUI(true);
	}
	async function load(manual=false){
		if(loading||busy)return;
		loading=true;refresh.disabled=add.disabled=true;
		if(!model)say('正在读取首跳…');
		try{
			const v=await request('list');
			const stamp=JSON.stringify(v);
			if(!model||stale||manual)say('');
			if(model&&model.rev!==v.rev){sessions.clear();results.replaceChildren();}
			model=v;stale=false;
			if(stamp!==lastStamp||manual)draw();else paintStatus();
			lastStamp=stamp;
		}catch(e){stale=true;say('读取首跳失败，'+e.message,true);paintStatus();}
		finally{loading=false;refresh.disabled=add.disabled=busy;}
	}
	function watch(){
		if(root.isConnected&&root.getClientRects().length&&!busy)load();
	}
	new IntersectionObserver(entries=>{if(entries.some(x=>x.isIntersecting))watch();}).observe(root);
	poll.add(watch,15);
	checks.hopStatus=paintStatus;
	function dialog(name,submit,cls,handler){
		const box=block('rg-editor rn-editor'), form=block('rn-form');
		const err=E('div',{class:'rg-editor-error',role:'alert'});
		const cancel=btn('取消',()=>ui.hideModal());
		const confirm=btn(submit,async()=>{
			if(busy||confirm.disabled)return;
			confirm.disabled=cancel.disabled=true;err.textContent='';
			const label=confirm.textContent;confirm.textContent='请稍候…';
			try{await handler();}
			catch(e){err.textContent=e.message||'请求失败，请刷新状态。';}
			finally{confirm.textContent=label;confirm.disabled=cancel.disabled=false;}
		},cls);
		const actions=block('rg-editor-actions');actions.append(cancel,confirm);
		box.append(form,err,actions);
		return {form,open:()=>ui.showModal(name,[box])};
	}
	async function change(op,payload,message){
		blockUI(true);
		try{
			const v=await request(op,payload);
			ui.hideModal();
			blockUI(false);
			await Promise.all([load(true),checks.refresh?.()]);
			if(!stale)say(message+(v.ms?'　验证 '+v.ms+' ms':''));
		}finally{blockUI(false);}
	}
	function confirmAction(n,op){
		const drop=op==='remove',rev=model.rev;
		const prompt=dialog(drop?'删除备用节点':'切换住宅首跳',drop?'确认删除':'验证并切换',drop?'rg-revoke':'rg-allow',
			()=>change(op,{id:n.id,rev},drop?'已删除备用节点。':'已切换到 '+title(n)+'。'));
		prompt.form.append(block('rn-value',title(n)+'　'+endpoint(n)),block('rg-sub',drop?
			'删除后不能恢复此节点的密钥。':'验证通过后，已放行设备将短暂重连。验证失败会保留当前节点。其他设备继续按原规则分流。'));
		prompt.open();
	}
	function edit(n){
		const fromOC=n?.id===0, id=n?.id||0, rev=model.rev, live=id!==0&&model.active===id;
		const popup=dialog(fromOC?'编辑为住宅专用 VPS':n?'编辑 VPS':'添加 VPS',live?'验证并应用':fromOC?'另存为专用节点':'保存节点','rg-allow',async()=>{
			const data={id,rev,origin:fromOC,kind:kind.value,name:name.value.trim(),server:server.value.trim(),port:Number(port.value),
				cipher:kind.value==='ss'?cipher.value:'',sni:kind.value==='trojan'?sni.value.trim():'',
				udp:udp.checked,uot:uot.checked&&udp.checked&&kind.value==='ss',password:password.value,keep:!!n?.auth&&!password.value};
			if(!data.name||!ipv4(data.server)||!Number.isInteger(data.port)||data.port<1||data.port>65535)
				throw new Error('请填写名称、有效的公网 IPv4 和端口。');
			if(!data.password&&!data.keep)throw new Error('请填写服务器密码或密钥。');
			await change('save',data,live?'已更新当前节点。':'已保存，可先测试再切换。');
			password.value='';
		});
		const form=popup.form;
		const input=(label,value='',props={})=>{
			const el=E('input',Object.assign({type:'text',autocomplete:'off','aria-label':label},props));el.value=value??'';
			const wrap=block('rg-field',null,'label');wrap.append(block('rg-caption',label,'span'),el);form.append(wrap);return el;
		};
		const select=(label,pairs,value)=>{
			const el=E('select',{'aria-label':label});
			for(const [key,text] of pairs)el.append(new Option(text,key));
			if(pairs.some(x=>x[0]===value))el.value=value;
			const wrap=block('rg-field',null,'label');wrap.append(block('rg-caption',label,'span'),el);form.append(wrap);return el;
		};
		const flag=(label,checked)=>{
			const wrapper=block('rg-toggle',null,'label'),ctrl=E('input',{type:'checkbox'});
			ctrl.checked=checked;wrapper.append(ctrl,block('',label,'span'));form.append(wrapper);return ctrl;
		};
		const name=input('节点名称',fromOC?n.name+' · 专用':n?.name,{maxlength:72,placeholder:'例如 西岸 01'});
		const server=input('VPS 地址',n?.server,{placeholder:'公网 IPv4'});
		const port=input('端口',n?.port,{type:'number',min:'1',max:'65535',placeholder:'1 – 65535'});
		const kind=select('协议',[['ss','Shadowsocks'],['trojan','Trojan · TLS']],n?.kind);
		const cipher=select('加密方式',['2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305',
			'aes-256-gcm','aes-128-gcm','chacha20-ietf-poly1305'].map(x=>[x,x]),n?.cipher);
		const sni=input('SNI 域名',n?.sni,{placeholder:'服务器证书对应的域名'});
		const password=input('密码或密钥','',{type:'password',autocomplete:'new-password',maxlength:256,
			placeholder:n?.auth?'留空保留原密钥，换地址或端口需重填':'请使用服务端配置的密码或密钥'});
		const udp=flag('支持 UDP',n?.udp??true),uot=flag('UDP over TCP · v2',n?.uot??false);
		function toggle(){
			cipher.parentNode.hidden=kind.value!=='ss';sni.parentNode.hidden=kind.value!=='trojan';
			uot.parentNode.hidden=kind.value!=='ss'||!udp.checked;
		}
		kind.onchange=udp.onchange=toggle;toggle();
		form.append(block('rg-sub',fromOC?'将设置保存成住宅专用节点，保留 OpenClash 原始配置。保存后可测试并单独切换。':
			live?'保存时先测试新参数。验证通过后，已放行设备将短暂重连。':'仅保存到工控机，不会切换当前首跳。'));
		popup.open();name.focus();
	}
	function quantile(a,p){
		const times=a.filter(Number.isFinite).sort((a,b)=>a-b);
		return times.length?times[Math.ceil(times.length*p)-1]+' ms':'—';
	}
	function medianText(a){return quantile(a,.5);}
	function shortText(s){
		return s.values.filter(Number.isFinite).length+'/'+s.values.length+' 成功 · '+s.time;
	}
	function stability(n){
		const dialogBox=dialog('测试稳定性','开始测试','rg-allow',async()=>{
			ui.hideModal();
			await start(n,Number(size.value));
		});
		const size=E('select',{'aria-label':'探测次数'});
		for(const [v,t] of [['10','10 次 · 间隔 2 秒'],['60','60 次 · 间隔 5 秒'],['120','120 次 · 间隔 15 秒']])size.append(new Option(t,v));
		dialogBox.form.append(block('rn-value',title(n)+'　'+endpoint(n)),size,
			block('rg-sub','每次仅通过选中首跳请求 Google 的 204 检测地址，不经过住宅代理。测试期间请保持页面打开。'));
		dialogBox.open();
	}
	function paintTest(s){
		const vals=s.values, good=vals.filter(Number.isFinite), count=good.length;
		const header=block('rn-test-head');
		header.append(block('rn-value',s.name+' · '+(s.total===1?'延迟':'稳定性')),
			block('rg-sub',(s.cancel?'已停止':s.done?'已完成':'测试中')+'　'+vals.length+' / '+s.total));
		if(!s.done&&!s.cancel&&s.total>1)header.append(btn('停止测试',()=>{
			s.cancel=true; s.wake?.(); paintTest(s);
		},'rn-stop'));
		const grid=block('rn-status');
		const metric=(key,txt)=>{
			const item=block('rn-stat');item.append(block('rg-sub',key),block('rn-value',txt));grid.append(item);
		};
		metric('成功率',vals.length?(100*count/vals.length).toFixed(1)+'%':'—');
		metric('延迟中位数',medianText(vals));metric('P95 延迟',quantile(vals,.95));
		metric('失败次数',String(vals.length-count));
		const bars=block('rn-bars');
		const max=Math.max(1,...good);
		for(let i=0;i<s.total;i++){
			const v=vals[i],bar=block('rn-bar'+(v===null?' rn-miss':v?' rn-pass':''));
			if(v)bar.style.height=Math.max(12,Math.round(100*v/max))+'%';
			bar.title='第 '+(i+1)+' 次 · '+(v?v+' ms':v===null?'失败':'待测');
			bars.append(bar);
		}
		const note=block('rg-sub','首跳至 www.gstatic.com 的 HTTPS 首字节时间，含握手。成功以返回 204 为准，不含住宅段。');
		results.replaceChildren(header);
		if(s.total>1)results.append(grid,bars);
		else results.append(block('rn-value',count?vals[0]+' ms':s.done?'测试失败':'等待应答…'));
		if(s.error)results.append(block('rg-failed',s.error));
		results.append(note);
	}
	async function start(n,total){
		if(busy||activeTest||!model)return;
		const rev=model.rev;
		const s={name:title(n),values:[],total,time:'',error:'',done:false,cancel:false};
		const interval=total===120?15000:total===60?5000:2000;
		activeTest=s;blockUI(true);say('');sessions.set(n.id,s);paintTest(s);
		results.scrollIntoView({block:'nearest'});
		try{
			for(let i=0;i<total&&!s.cancel&&root.isConnected;i++){
				try{
					const v=await request('test',{id:n.id,rev});
					if(!Number.isFinite(v.ms))throw new Error('未收到测试结果。');
					s.values.push(v.ms);s.error='';
				}catch(e){
					s.values.push(null);s.error=e.message;
					if(s.error.includes('节点列表已变化'))s.cancel=true;
				}
				s.time=new Date().toLocaleTimeString('zh-CN',{hour12:false});
				paintTest(s);
				if(!s.cancel&&i+1<total)await new Promise(resolve=>{
					const timer=setTimeout(resolve,interval);
					s.wake=()=>{clearTimeout(timer);resolve();};
				});
			}
		}finally{
			s.done=true;activeTest=null;blockUI(false);draw();paintTest(s);
		}
	}
	return root;
}

const readHistory = rpc.declare({ object:'resgw', method:'history', params:['data'] });
const histRoutes = { via:'住宅双跳', direct:'白名单直连', block:'阻断', unknown:'未识别', system:'网关事件', probe:'住宅探测', dns:'本地 DNS' };
const histStates = {
	routed:'已选路', blocked:'已阻断', failed:'拨号失败', dns_error:'解析失败', auth:'认证失败',
	unreachable:'不可达', refused:'连接被拒', reset:'连接中断', timeout:'拨号超时', ok:'探测成功',
	changed:'出口变化', probe_failed:'探测失败', start:'核心启动', active:'开始接管', revoked:'撤销接管',
	hold:'保护阻断', stop:'停止接管', local:'计数快照'
};

function historyPanel(root, checks, leave) {
	const pane = block('rh-pane', null, 'section');
	pane.hidden = true;
	root.append(pane);
	const button = (title, fn) => {
		const b = E('button', { type:'button', 'class':'rg-btn' }, title);
		b.addEventListener('click', fn);
		return b;
	};
	const top = block('rh-top');
	const title = block('rh-title','出口历史','h3');
	const count = block('rh-count','','span');
	const close = button('返回设备', () => { generation++; pane.hidden = true; leave(); });
	top.append(title,count,close);
	const bar = block('rh-filters');
	const field = (name, node, wide) => {
		const label = block(wide ? 'rh-wide' : '', name, 'label');
		label.append(node);
		bar.append(label);
		return node;
	};
	const select = (title, list) => {
		const el = field(title, E('select'));
		for (const [value, label] of list) el.append(new Option(label, value));
		return el;
	};
	const device = select('设备', [['','全部已记录设备']]);
	const search = field('目标或地址',E('input',{ type:'search', placeholder:'域名、设备 IP、出口 IP 或节点', autocomplete:'off', maxlength:253 }),true);
	const category = select('记录类型', [
		['all','全部事件'],['error','失败与阻断'],['via','住宅双跳'],['direct','白名单直连'],
		['probe','出口探测'],['changed','出口变化'],['system','网关事件'],['dns','DNS 接管与上游'],['TCP','TCP'],['UDP','UDP']
	]);
	const hours = select('时间范围',[['24','最近 24 小时'],['6','最近 6 小时'],['1','最近 1 小时'],['0.25','最近 15 分钟'],['at','定位前后 10 分钟']]);
	const zone = select('显示时区',[['Asia/Shanghai','北京时间'],['America/Los_Angeles','洛杉矶时间'],['UTC','UTC']]);
	const anchor = field('事件时间',E('input',{type:'datetime-local',step:'1'}));
	anchor.parentNode.hidden = true;
	const refresh = button('查询', () => load());
	const reset = button('重置', () => open());
	const download = button('导出 CSV', exportCSV);
	const actions = block('rh-actions');
	actions.append(refresh,reset,download);
	bar.append(actions);
	const help = block('rh-note','仅记录已接管设备的 TCP 连接、UDP 会话和拨号尝试。重试可产生多行，已选路不代表网站响应成功。出口 IP 为同设备最近 2 分钟内的独立 HTTPS 探测，不代表目标网站逐次观测。');
	const hint = E('div',{ 'class':'rh-hint',role:'status' });
	const list = block('rh-list');
	const bottom = block('rh-pager');
	const prev = button('上一页', () => load(page - 1));
	const next = button('下一页', () => load(page + 1));
	const index = block('rg-sub', '', 'span');
	bottom.append(prev,index,next);
	pane.append(top,bar,help,hint,list,bottom);

	let generation=0, page=0, total=0, cursors=[], query=null, names=new Map(), exporting=false;
	function dateText(ms, name, full) {
		if (!ms) return '';
		const dt = new Intl.DateTimeFormat('sv-SE',{ timeZone:name, year:'numeric',month:'2-digit',
			day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23' }).format(ms);
		return full ? dt : dt.slice(5);
	}
	function eventTime(input, name) {
		const wall=Date.parse(input+'Z');
		if (!Number.isFinite(wall)) throw new Error('请填写要定位的事件时间。');
		let t=wall;
		for (let i=0;i<3;i++) t+=wall-Date.parse(dateText(t,name,true).replace(' ','T')+'Z');
		if (!Number.isFinite(t) || Date.parse(dateText(t,name,true).replace(' ','T')+'Z')!==wall)
			throw new Error('这个时区内没有该时间，请核对夏令时。');
		return t;
	}
	function options() {
		const q = { mac:device.value, q:search.value.trim(), category:category.value };
		if (hours.value==='at') {
			const ms=eventTime(anchor.value,zone.value);
			q.from=ms-600000;
			q.until=ms+600000;
		} else q.hours=Number(hours.value);
		return q;
	}
	function coreEvent(v) {return v.proto==='DoH' || v.proto==='CORE-TCP' || v.proto==='CORE-UDP';}
	function pathLabel(v) {return coreEvent(v) && v.path==='direct' ? '核心直连' : histRoutes[v.path] || '未识别';}
	function resultLabel(v) {return histStates[v.result] || '未知结果';}
	function source(v) { return v.src ? v.src + (v.sport ? ':'+v.sport : '') : ''; }
	function dest(v) { return v.host ? (v.host.includes(':') ? '['+v.host+']' : v.host)+(v.port ? ':'+v.port : '') : ''; }
	function paint(data) {
		const tz=zone.value;
		const line = (one,two,cls) => {
			const cell=block(cls||'');
			cell.append(block('',one),block('rg-sub',two||''));
			return cell;
		};
		const head=block('rh-head rh-row');
		for (const text of ['时间 / 协议','设备 / 来源','目标 / 规则','路径 / 首跳','参考出口 / 采样时间','事件结果'])
			head.append(block('',text));
		list.replaceChildren(head);
		if (!data.rows.length) list.append(block('rh-empty','该时段没有匹配记录。仅从安装新版后开始记录。'));
		for (const v of data.rows) {
			const row=block('rh-row');
			const destText=dest(v) || (v.proto==='CHECK' ? 'api.ipify.org' : v.proto==='DNS' ? 'DNS 重定向' : '住宅网关');
			const rule=v.proto==='DNS' ? '当前规则累计 '+v.rule+' 次' : v.rule==='Match' ? '默认规则' :
				v.rule.startsWith('DomainSuffix(') ? v.rule.replace('DomainSuffix(', '域名后缀 (') :
				v.rule || (v.proto==='SYS' ? v.endpoint : '');
			const route=block('rh-path');
			route.append(badge(pathLabel(v), v.path==='via' ? 'ok' : v.path==='block' ? 'error' : 'neutral'));
			route.append(block('rg-sub',v.path==='direct' ? '原宽带' : v.node || v.endpoint || ''));
			if (v.node && v.endpoint) route.append(block('rg-sub',v.endpoint));
			const ip = v.ip || (v.path==='direct' ? '公网未实测' : v.path==='block' ? '无出口' : v.proto==='SYS' ? '—' : '暂无实测');
			const stamp = v.ip ? dateText(v.sampled,tz,false) : v.wan && v.path==='direct' ? 'WAN '+v.wan : '';
			const state=block('rh-outcome',resultLabel(v));
			if (v.result==='changed') state.classList.add('rh-change');
			else if (!['ok','routed','start','active','revoked','stop','local','answer'].includes(v.result) || v.path==='unknown') state.classList.add('rg-failed');
			const id=line(names.get(v.mac)||v.mac.toUpperCase(),coreEvent(v) ? (v.proto==='DoH' ? '网关 DNS 上游' : '网关核心发起') : source(v)||v.mac.toUpperCase());
			id.title=v.mac.toUpperCase();
			row.append(line(dateText(v.ts,tz,false),v.proto+' · #'+v.id),id,
				line(v.domain || destText,v.domain ? [destText,rule].filter(Boolean).join(' · ') : rule),route,line(v.proto==='DNS' ? '本地接管' : ip,stamp,'rh-exit'),state);
			list.append(row);
		}
	}
	function busy(on){
		for (const el of bar.querySelectorAll('input,select,button')) el.disabled=on;
		download.disabled=(!query || !total || on) && !exporting;
		prev.disabled=on || page===0;
		next.disabled=on || !cursors[page+1];
	}
	async function fetchPage(filter,cursor) {
		const data=await readHistory(JSON.stringify(Object.assign({},filter,{before:cursor||undefined})));
		if (!data || !data.ok || !Array.isArray(data.rows)) throw new Error(data?.error || '读取历史失败，请核对权限或重新登录。');
		return data;
	}
	async function load(n) {
		const gen=++generation;
		if (n==null) {query=null; page=0; cursors=[0]; total=0; count.textContent='';}
		busy(true);
		hint.textContent='读取中…';
		hint.className='rh-hint';
		try {
			const params=query||options();
			const data=await fetchPage(params,cursors[n||0]);
			if (gen!==generation) return;
			query=Object.assign({},params,{from:data.from,until:data.until});
			delete query.hours;
			page=n||0;
			cursors[page+1]=data.next;
			if (data.total!=null) total=data.total;
			count.textContent=total.toLocaleString()+' 条';
			index.textContent='第 '+(page+1)+' 页';
			const gaps=[];
			if(data.trimmed) gaps.push('容量回收于 '+dateText(data.trimmed,zone.value,false));
			if(data.lost) gaps.push('可能漏记于 '+dateText(data.lost,zone.value,false));
			const stamp = dateText(data.from,zone.value,false)+' 至 '+dateText(data.until,zone.value,false);
			hint.textContent=stamp+(gaps.length?' · 历史不完整，'+gaps.join('，'):'');
			hint.classList.toggle('rg-failed',!!gaps.length);
			paint(data);
		} catch(error) {
			if (gen===generation) {
				hint.textContent=error.message||'查询失败';
				hint.classList.add('rg-failed');
				if (!query) {list.replaceChildren();index.textContent='';}
			}
		} finally {if (gen===generation) busy(false);}
	}
	async function exportCSV() {
		if (exporting) {
			generation++; exporting=false; download.textContent='导出 CSV'; hint.textContent='已取消导出'; busy(false);return;
		}
		if (!query) return;
		const gen=++generation;
		exporting=true; busy(true); download.textContent='取消导出';
		const esc=x=>'"'+String(x??'').replace(/^[=+@\-\t\r]/,"'$&").replace(/"/g,'""')+'"';
		const content=['\ufeff序号,时间UTC,时间戳毫秒,MAC,设备,来源IP,来源端口,协议,目标,目标端口,路径,结果,匹配规则,首跳,住宅端点,参考出口IP,采样时间UTC,WAN接口地址,连接域名\r\n'];
		let before=0, done=0;
		try {
			do {
				const data=await fetchPage(query,before);
				if (gen!==generation) return;
				const chunk=[];
				for(const v of data.rows) chunk.push([v.id,new Date(v.ts).toISOString(),v.ts,v.mac,names.get(v.mac),v.src,v.sport||'',v.proto,v.host,v.port||'',pathLabel(v),resultLabel(v),v.rule,v.node,v.endpoint,v.ip,v.sampled?new Date(v.sampled).toISOString():'',v.wan,v.domain].map(esc).join(',')+'\r\n');
				content.push(chunk.join(''));
				done+=data.rows.length;
				hint.textContent='正在导出 '+done.toLocaleString()+' 条';
				if(data.next && before && data.next>=before) throw new Error('分页游标异常，请刷新后重试。');
				before=data.next;
			} while(before);
			const url=URL.createObjectURL(new Blob(content,{type:'text/csv;charset=utf-8'}));
			const a=document.createElement('a');
			a.href=url;a.download='resgw-'+query.until+'.csv';a.click();
			window.setTimeout(()=>URL.revokeObjectURL(url),30000);
			hint.textContent='已导出 '+done.toLocaleString()+' 条记录，CSV 时间为 UTC。';
		} catch(e){if(gen===generation)hint.textContent='导出未完成，'+e.message;}
		finally{if(gen===generation){exporting=false;download.textContent='导出 CSV';busy(false);}}
	}
	function open(mac) {
		const info=checks.info||{};
		const clients=new Map((info.clients||[]).map(v=>[v.mac,v]));
		const known=new Set([...clients.keys(),...Object.keys(info.configured||{}),...Object.keys(info.labels||{}),...(info.approved||[])]);
		if (mac) known.add(mac);
		names=new Map();
		device.replaceChildren(new Option('全部已记录设备',''));
		for(const id of known) {
			const d=Object.assign({mac:id},clients.get(id),info.labels?.[id]);
			names.set(id,displayName(d));
			device.append(new Option(displayName(d)+' · '+(d.ip||id),id));
		}
		exporting=false;download.textContent='导出 CSV';
		device.value=mac||'';hours.value='24';anchor.value='';anchor.parentNode.hidden=true;category.value='all';search.value='';
		pane.hidden=false;
		load();
	}
	hours.addEventListener('change',()=>{anchor.parentNode.hidden=hours.value!=='at';if(hours.value==='at')anchor.focus();else load();});
	for (const el of [zone,device,category]) el.addEventListener('change',()=>load());
	for (const el of [search,anchor]) el.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();load();}});
	return open;
}

function dashboard(checks, settings) {
	const root = block('rg-wrap');
	root.id = 'rg-main';
	const overview = block('rg-overview');
	const heading = block('rg-head');
	const identity = block('rg-identity');
	const mark = block('rg-mark');
	mark.append(icon('gateway'));
	const title = block('rg-title', '住宅代理网关');
	title.setAttribute('role', 'heading');
	title.setAttribute('aria-level', '2');
	const status = block('rg-state', '读取中', 'span');
	const name = block('rg-name');
	name.append(title, status);
	const details = block('rg-heading-text');
	const subtitle = block('rg-caption-line');
	details.append(name, subtitle);
	identity.append(mark, details);
	const options = E('button', { type: 'button', 'class': 'rg-btn', 'aria-controls':'rg-settings' });
	const clock = block('rg-clock');
	const records = E('button',{type:'button','class':'rg-btn rh-open'},'出口历史');
	heading.append(identity, clock, records, options);
	overview.append(heading);
	const warning = block('rg-warning');
	const panel = block('rg-panel');
	const board = block('rg-board');
	const top = block('rg-toolbar');
	const filters = block('rg-stats');
	filters.setAttribute('role','group');
	filters.setAttribute('aria-label','设备统计和筛选');
	const matched = block('rg-matched');
	const group = block('rg-group');
	group.append(block('rg-section-title','设备管理'), matched);
	const find = block('rg-query');
	const input = E('input', { type: 'search', 'aria-label': '搜索备注、主机名、IP 或 MAC', placeholder: '搜索设备、备注、IP 或 MAC', autocomplete: 'off' });
	find.append(icon('search'), input);
	const reload = E('button', { type: 'button', 'class': 'rg-btn rg-refresh', title: '刷新设备列表', 'aria-label': '刷新设备列表' }, [icon('refresh'), '刷新']);
	const tools = block('rg-tools');
	tools.append(find, reload);
	top.append(group, tools);
	const rows = block('rg-grid');
	const message = E('div', { role: 'status', 'class': 'rg-msg' });
	board.append(filters, top, message, rows);
	const help = block('rg-help', null, 'details');
	const note = block('rg-note');
	const infoBox = block('rg-details');
	const retry = E('button', { type: 'button', 'class': 'rg-btn', title: '只重载已保存的住宅网关配置' }, '重新载入已保存的配置');
	const summary = block('rg-summary');
	help.append(block('rg-help-toggle', '链路与放行说明', 'summary'), note, infoBox);
	summary.append(help, retry);
	panel.append(board);
	settings.id = 'rg-settings';
	root.append(overview, warning, panel, settings, summary);
	const showHistory = historyPanel(root, checks, () => {
		root.classList.remove('rh-visible');
		records.focus();
	});
	function openHistory(mac) {
		showSettings(false);
		root.classList.add('rh-visible');
		showHistory(mac);
		root.scrollIntoView({block:'start'});
	}
	records.addEventListener('click', () => openHistory());
	let mode = 'all', busy = false, pending = '', stale = false, inFlight = null;
	let revision = 0, lastList = '', notification;
	const tabs = {};
	for (const [key, label, symbol] of [
		['all','全部设备','devices'], ['online','当前在线','activity'], ['allowed','已放行','check'],
		['default','未放行','globe'], ['blocked','已阻断','blocked'], ['via','双跳活跃','via']
	]) {
		const count = block('rg-count', '0', 'span');
		const mark = block('rg-stat-icon',null,'span');
		mark.append(icon(symbol));
		const button = E('button', { type:'button', 'class':'rg-stat rg-stat-' + key,
			'aria-pressed': String(key === mode), title:key === 'via' ? '按有该路径活动连接的设备计数，点击筛选' : '筛选' + label },
			[mark, block('rg-stat-label',label,'span'), count]);
		button.addEventListener('click', () => {
			mode = key;
			for (const id in tabs) tabs[id].button.setAttribute('aria-pressed', String(mode === id));
			draw();
		});
		filters.append(button);
		tabs[key] = { count, button };
	}
	function showSettings(open) {
		root.classList.toggle('rg-config', open);
		options.replaceChildren(icon(open ? 'back' : 'settings'), open ? '返回设备' : '网关设置');
		options.setAttribute('aria-expanded', String(open));
	}
	showSettings(false);
	options.addEventListener('click', () => showSettings(!root.classList.contains('rg-config')));
	function notify(text, error) {
		window.clearTimeout(notification);
		message.classList.toggle('rg-failed', !!error);
		message.textContent = text;
		if (!error && !busy) notification = window.setTimeout(() => { message.textContent = ''; }, 4000);
	}
	function renderCard(d, saved, active, info) {
		const row = block('rg-card' + (saved ? ' rg-approved' : ''), null, 'article');
		row.setAttribute('aria-label', displayName(d));
		row.dataset.mac = d.mac;
		const live = online(d);
		const label = live ? '在线' : ({ bridge:'最近接入', stale:'近期可见', lease:'仅有租约' }[d.presence] || '未发现');
		const cell = block('rg-device');
		const kind = d.kind || d.inferred;
		const avatar = block('rg-avatar' + (live ? ' rg-present' : ''));
		if (kind) avatar.title = kind;
		avatar.append(icon(deviceIcon(kind)));
		const device = block('rg-label');
		const presence = block('rg-live ' + (live ? 'rg-now' : ''), label, 'span');
		const note = E('button', { type:'button', 'class':'rg-edit rg-note-edit', title:'编辑备注和设备类型' });
		note.append(block('rg-host', displayName(d), 'span'), icon('pencil'));
		note.setAttribute('aria-label', '编辑备注 ' + displayName(d));
		note.disabled = !!(busy || stale || checks.readonly || !info.note_types);
		note.addEventListener('click', () => editNote(d, info, async cleared => {
			if (inFlight) await inFlight;
			await refresh();
			notify(stale ? '备注已保存，请刷新列表核对。' : cleared ? '已清除备注和设备类型。' : '已保存设备备注。', stale);
		}));
		device.append(note);
		if (d.note && d.name && d.name !== d.note) device.append(block('rg-sub rg-original', d.name));
		cell.append(avatar, device, presence);
		if (saved || active || info.configured[d.mac]) {
			const history=E('button',{type:'button','class':'rg-edit rh-card',title:'查看这台设备最近 24 小时的出口记录'},'历史');
			history.addEventListener('click',()=>openHistory(d.mac));
			cell.append(history);
		}
		const address = block('rg-address');
		const ip = block('rg-ip', d.ip || '尚无 IP 地址');
		if (d.addresses?.length > 1) ip.title = d.addresses.join('\n');
		address.append(ip, block('rg-mac', d.mac.toUpperCase()));
		const route = block('rg-path');
		route.append(block('rg-path-title','当前链路','span'), renderPath(info, d, saved, active));
		const approval = block('rg-permission');
		const p = info.configured[d.mac];
		const open = () => editProxy(d, info, async action => {
			if (action === 'both') return change(d, false);
			notify(action === 'remove' ? '已清除这台设备的住宅代理。' : '已保存这台设备的住宅代理。');
			if (inFlight) await inFlight;
			await refresh();
		});
		const noteOnly = !d.presence && !saved && !active && !p;
		if (p || saved || active) {
			const edit = E('button', { 'class':'rg-edit',type:'button' }, p ? '编辑代理' : '设置代理');
			edit.addEventListener('click', open);
			edit.disabled = !!(busy || stale || checks.readonly);
			const detail = block('rg-sub');
			if (p) {
				approval.append(block('rg-server', p.server + ':' + p.port));
				detail.append(block('', p.protocol.toUpperCase() + ' · ', 'span'));
			}
			detail.append(edit);
			approval.append(detail);
		} else {
			approval.append(block('rg-unset', noteOnly ? '设备接入后可设置' : '未设置住宅代理'));
		}
		const action = block('rg-action');
		const cancel = saved || active;
		const button = E('button', { type:'button', 'class':'rg-btn ' + (cancel ? 'rg-revoke' : p ? 'rg-allow' : 'rg-setup') },
			pending === d.mac ? '处理中…' : (cancel ? '取消放行' : p ? '一键放行' : [icon('plus'), '设置代理']));
		const blocked = !cancel && p && (!info.enabled || info.offload || info.openclash.conflict.length);
		button.disabled = !!(busy || stale || checks.readonly || blocked || noteOnly);
		button.title = checks.readonly ? '当前账号只有查看权限' : noteOnly ? '设备再次接入后可设置代理' : blocked ? '请先启用住宅网关并处理上方提示' : displayName(d) + ' · ' + d.mac;
		button.addEventListener('click', () => !cancel && !p ? open() : change(d, cancel));
		action.append(button);
		const foot = block('rg-card-foot');
		foot.append(approval, action);
		row.append(cell, address, route, foot);
		return row;
	}
	function draw() {
		const info = checks.info;
		if (!info) return;
		const approved = new Set(info.approved);
		const active = new Set(info.active);
		const all = new Map(info.clients.map(d => [d.mac, d]));
		for (const mac of [...approved, ...active, ...Object.keys(info.configured)]) if (!all.has(mac)) all.set(mac, { mac });
		for (const [mac, label] of Object.entries(info.labels || {}))
			all.set(mac, Object.assign({}, all.get(mac) || { mac }, label));
		const list = Array.from(all.values());
		// 手动放行、实际阻断和活跃双跳连接分别统计。
		const groups = {
			all: () => true, online, allowed: d => approved.has(d.mac), default: d => !approved.has(d.mac),
			blocked: d => info.blocked?.includes(d.mac),
			via: d => active.has(d.mac) && d.flows?.via > 0
		};
		for (const key in groups) tabs[key].count.textContent = list.filter(groups[key]).length;
		const q = input.value.trim().toLowerCase();
		const shown = list.filter(d => groups[mode](d) &&
			(!q || [displayName(d), d.name, d.kind || d.inferred, d.mac, d.mac.replace(/:/g,''), ...(d.addresses || [])].some(s => s && s.toLowerCase().includes(q.replace(/-/g, s === d.mac ? ':' : '-')))));
		matched.textContent = (q || mode !== 'all' ? shown.length + ' / ' : '') + all.size + ' 台';
		const key = JSON.stringify([mode, shown, info.approved, info.active, info.enabled, info.openclash.enabled, info.guarded,
			info.capturing, info.blocked, info.routes, info.configured, info.openclash.lan, info.error, info.offload, info.openclash.conflict, busy, pending, stale]);
		if (key !== lastList) {
			lastList = key;
			const focus = rows.contains(document.activeElement) ? document.activeElement.closest('.rg-card')?.dataset.mac : null;
			const focusClass = document.activeElement?.matches('.rg-note-edit') ? '.rg-note-edit'
				: document.activeElement?.matches('.rg-edit') ? '.rg-permission .rg-edit' : '.rg-action button';
			rows.replaceChildren();
			for (const d of shown) {
				const row = renderCard(d, approved.has(d.mac), active.has(d.mac), info);
				rows.append(row);
				if (focus === d.mac) row.querySelector(focusClass)?.focus({ preventScroll: true });
			}
			if (!shown.length) rows.append(block('rg-empty', !list.length
				? '暂未发现设备。设备接入后会自动显示。'
				: q ? '没有符合搜索条件的设备' : mode === 'allowed' ? '尚未放行任何设备' : mode === 'default' ? '没有未放行的设备' : mode === 'online' ? '暂无在线设备' : '暂无使用这条链路的设备'));
		}
		const oc = info.openclash;
		subtitle.textContent = (info.lan || 'LAN') + '　·　' +
			(oc.lan ? '未放行设备按 OpenClash 规则分流' : oc.enabled ? 'OpenClash 分流未就绪' : '未放行设备沿用原网络');
		const problem = info.error || info.offload || oc.conflict.length || (info.enabled && !info.waiting &&
			(!info.guarded || !info.capturing || Object.values(info.routes).some(r => !r.running || expected(r) === '不可用' || r.error)));
		status.className = 'rg-state' + (problem || stale ? ' rg-error' : info.enabled ? ' rg-ok' : '');
		status.className = 'rg-state' + (problem || stale || checks.statusStale ? ' rg-error' : info.enabled ? ' rg-ok' : '');
		status.textContent = stale ? '刷新失败' : checks.statusStale ? '状态延迟' : !info.enabled ? '已关闭' : info.blocked?.length ? '阻断保护中' : problem ? '请检查' : '已启用';
		warning.replaceChildren();
		if (stale) warning.append(block('', '状态刷新失败，列表保留上次结果。请刷新或重新登录。'));
		if (checks.statusStale) warning.append(block('', '状态采集延迟，当前显示最近一次有效快照。'));
		if (!info.enabled) warning.append(block('', '住宅代理已关闭。请先在网关设置中启用并保存应用。'));
		if (info.error) warning.append(block('', info.error));
		if (oc.conflict.length) {
			warning.append(block('', '请在 OpenClash 完成以下调整，保存并重启 OpenClash 后重新载入网关。'));
			for (const reason of oc.conflict) warning.append(block('', '· ' + reason));
		}
		if (info.offload) warning.append(E('div', {}, [ '请在 ',
			E('a', { href:L.url('admin','network','firewall'),target:'_blank',rel:'noopener' }, '防火墙常规设置'),
			' 关闭软件和硬件流量分载，保存应用后返回此页。' ]));
		if (info.capturing && info.active.some(id => info.configured[id]?.udp) && !info.udp)
			warning.append(block('', 'UDP 引流失败，请检查 kmod-nft-tproxy 和路由表 172。'));
		if (info.enabled && !info.waiting && !info.error && !info.capturing && !info.blocked?.length)
			warning.append(block('', '未检测到完整的接管规则，请检查防火墙后重载网关。'));
		if (info.first_hop?.error) warning.append(block('', info.first_hop.error));
		if (info.blocked?.length) warning.append(block('', info.blocked.length + ' 台设备已阻断。请在「机场首跳」核对当前节点并检查设备代理，再重新载入网关。'));
		if (oc.enabled && !oc.lan) warning.append(block('', '未检测到 OpenClash 的 LAN 分流规则，未放行设备的出口需要核对。'));
		infoBox.replaceChildren(block('rg-info-title', '放行后走专用首跳 → 住宅代理。首跳未就绪时阻断外网。'));
		infoBox.append(block('rg-sub', '未放行设备沿用原有网络。首跳正常时，直连白名单仅作用于已放行设备。'));
		retry.hidden = !!(checks.readonly || !info.enabled || (info.waiting && !active.size && !info.error));
		retry.disabled = busy || stale;
		note.textContent = '双跳活跃按当前有双跳连接的设备统计。已阻断表示防火墙已阻止该设备访问外网。';
	}
	function refresh(manual) {
		if (busy || inFlight) return inFlight || Promise.resolve();
		const ticket = ++revision;
		if (manual) reload.classList.add('rg-loading');
		inFlight = fs.exec(executable, ['status']).then(reply => {
			if (ticket !== revision) return;
			const info = JSON.parse(reply.stdout);
			if (reply.code || !Array.isArray(info.approved) || !Array.isArray(info.clients)) throw new Error();
			checks.offload = info.offload;
			checks.info = info;
			checks.statusStale = info.snapshot_stale === true;
			checks.hopStatus?.();
			stale = false;
			clock.textContent = '每 5 秒更新 · ' + new Date().toTimeString().slice(0,8);
			draw();
		}).catch(() => {
			if (ticket !== revision) return;
			stale = true;
			checks.statusStale = true;
			checks.hopStatus?.();
			if (checks.info) draw();
			else {
				status.textContent = '未连接';
				warning.textContent = '无法读取状态，请重新登录 LuCI 或刷新页面。';
			}
		}).finally(() => {
			inFlight = null;
			reload.classList.remove('rg-loading');
		});
		return inFlight;
	}
	async function change(device, cancel) {
		if (busy || stale || checks.readonly) return;
		busy = true;
		revision++;
		pending = device?.mac || '';
		reload.disabled = true;
		notify(device ? '正在更新设备名单…' : '正在重新载入已保存的配置…');
		draw();
		const who = device && displayName(device);
		try {
			const result = device ? await deviceCalls[cancel ? 'revoke' : 'allow'](device.mac)
				: { ok: !(await fs.exec('/etc/init.d/resgw', ['reload'])).code };
			if (!result.ok) notify(result.error || '操作未生效，请检查网关状态。', true);
			else notify(device ? who + (cancel ? ' 已取消放行，新连接恢复默认分流。' : ' 已加入放行名单。请查看设备卡片，首跳不可用时会阻断外网。') : '已重新载入网关配置。');
		} catch (e) {
			notify('操作结果未确认，请查看刷新后的状态。若权限已变更，请重新登录。', true);
		} finally {
			if (inFlight) await inFlight;
			pending = '';
			busy = false;
			reload.disabled = false;
			stale = true;
			await refresh();
		}
	}
	retry.addEventListener('click', () => change(null));
	input.addEventListener('input', draw);
	reload.addEventListener('click', () => refresh(true));
	poll.add(() => refresh(false), 5);
	checks.refresh = refresh;
	return refresh(false).then(() => root);
}

return view.extend({
	handleSave: null, handleSaveApply: null, handleReset: null,
	load: async function() {
		const reply = await fs.exec(executable,['settings']);
		if (reply.code) throw new Error(reply.stderr || '无法读取网关数据库，请检查备份。');
		return JSON.parse(reply.stdout);
	},
	render: function(initial) {
		const m = new form.JSONMap({main: Object.assign({},initial)}, null, '每台设备的住宅代理在设备卡片上设置。此处仅修改共用选项。');
		m.readonly = !L.hasViewPermission();
		const checks = { readonly: m.readonly };
		const s = m.section(form.NamedSection, 'main', 'main');
		s.addremove = false;
		s.tab('home', '基础设置');
		s.tab('relay', '机场首跳');
		s.tab('allow', '直连白名单');
		const enabled = s.taboption('home', form.Flag, 'enabled', '启用住宅代理',
			'只接管已配置并手动放行的设备。关闭后保留名单，新连接恢复默认分流。');
		enabled.rmempty = false;
		enabled.validate = function(id, value) {
			return value !== '1' || !checks.offload || '请先关闭防火墙流量分载';
		};
		let o;
		const relay = s.taboption('relay', form.DummyValue, 'relay', '住宅专用首跳');
		relay.renderWidget = () => hopPanel(checks);
		o = s.taboption('allow', form.DynamicList, 'bypass', '放行设备的直连目标',
			'每项写一个目标。example.com 只匹配本域，*.example.com 和 +.example.com 包含本域及任意层级子域。也支持 192.0.2.10 和 192.0.2.0/24。DNS 返回真实 IP。常用网页端口按当前 TCP 连接可见的域名匹配，无法识别时仅匹配 IP。UDP 仍走住宅双跳或阻断。');
		o.placeholder = '*.example.com';
		o.validate = function(id, value) {
			return !value || validRule(value) || '请填写域名、*.域名、+.域名、IPv4 或 IPv4 网段';
		};

		return m.render().then(content => {
			checks.readonly = m.readonly;
			const settings = block('rg-settings');
			settings.append(content);
			const actions = block('rg-save-bar');
			const error = E('span',{'class':'rg-editor-error',role:'alert'});
			const reset = E('button',{type:'button','class':'rg-btn'},'放弃修改');
			const apply = E('button',{type:'button','class':'rg-btn rg-allow'},'保存并应用');
			reset.addEventListener('click', () => window.location.reload());
			apply.addEventListener('click', async () => {
				if (m.readonly || apply.disabled) return;
				apply.disabled = reset.disabled = true;
				error.textContent = '';
				try {
					m.checkDepends();
					await m.parse();
					const raw = m.data.get('json','main');
					const data = { revision:initial.revision, bypass:raw.bypass || [] };
					data.enabled = raw.enabled || '0';
					data.relay = 'openclash';
					const result = await saveGateway(JSON.stringify(data));
					if (!result.ok) {
						error.textContent = result.error || '保存失败，请检查配置。';
						await checks.refresh();
						return;
					}
					window.location.reload();
				} catch (e) {
					error.textContent = e?.message || '未能确认保存结果，请刷新后核对。';
				} finally { apply.disabled = reset.disabled = false; }
			});
			actions.append(error,reset,apply);
			if (!m.readonly) settings.append(actions);
			filterWhitelist(settings);
			// LuCI 保存或重置后会重新生成设置控件。
			new MutationObserver(() => filterWhitelist(settings)).observe(settings, { childList:true, subtree:true });
			return dashboard(checks, settings).then(root => {
				root.prepend(E('link',{ rel:'stylesheet', href:L.resource('view/resgw.css') + '?v=100' }));
				return root;
			});
		});
	}
});
