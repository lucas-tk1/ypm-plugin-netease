// 网易云音乐 plugin for YesPlayMusic.
//
// Requests go out two ways:
// - web: plain /api/ calls on music.163.com with the account cookie.
// - eapi: the desktop client's encrypted calls on interfacepc.music.163.com
//   (AES-ECB through host.crypto.aesEcbEncrypt, signed with md5).
// Sign-in is the phone app's QR scan, shown through host.signInPrompt.

const t = host.t;
const tf = (s, vars = {}) => t(s).replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));

const SITE = "https://music.163.com";
const EAPI = "https://interfacepc.music.163.com";
const EAPI_KEY = "e82ckenh8dichen8";
const UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
const EAPI_UA = "NeteaseMusic 9.0.90/5038 (iPhone; iOS 16.2; zh_CN)";
const PAGE = 50;
const LIBRARY_PAGE = 500;
const LEVELS = ["standard", "higher", "exhigh", "lossless", "hires"];

// ── Errors ──

function fail(code, message, transient = false) {
  const e = new Error(message);
  e.code = code;
  if (transient) e.transient = true;
  return e;
}

// -460: NetEase thinks this request looks risky. The next one usually passes.
function check(r, path, allowed = [200]) {
  const code = Number(r && r.code);
  if (allowed.includes(code)) return r;
  const message = (r && (r.message || r.msg)) || t("请求失败");
  if (code === 301 || code === 302 || code === 401) {
    resetSession();
    throw fail("signIn", t("请先登录网易云音乐"));
  }
  throw fail("", tf("网易云 {path}：{message}（{code}）", { path, message, code }), code === -460);
}

async function retry(run, attempts = 3) {
  for (let i = 1; ; i++) {
    try {
      return await run();
    } catch (e) {
      if (!e.transient || i >= attempts) throw e;
      await new Promise((r) => setTimeout(r, i * 300 + Math.random() * 200));
    }
  }
}

// ── Session ──

let epoch = 0; // bumped on sign-in/out, so late answers don't bring cookies back
let likedCache = null;

const cookies = () => host.storage.get("cookies") || {};
const me = () => host.storage.get("account") || null;

function resetSession() {
  epoch++;
  likedCache = null;
  host.storage.remove("cookies");
  host.storage.remove("account");
}

function requireAccount() {
  const a = me();
  if (!a || !cookies().MUSIC_U) throw fail("signIn", t("请先登录网易云音乐"));
  return a;
}

function storeCookies(headers, gen) {
  if (gen !== epoch) return;
  const jar = cookies();
  let changed = false;
  for (const line of headers.getSetCookie()) {
    const m = /^\s*(MUSIC_U|__csrf|NMTID)=([^;]*)/.exec(line);
    if (!m) continue;
    if (!m[2] || /;\s*max-age=0(?:;|$)/i.test(line)) delete jar[m[1]];
    else jar[m[1]] = m[2];
    changed = true;
  }
  if (changed) host.storage.set("cookies", jar);
}

const cookieHeader = (jar = cookies()) =>
  Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");

function deviceId() {
  let d = host.storage.get("device");
  if (!d) {
    d = Array.from({ length: 52 }, () => Math.floor(Math.random() * 16).toString(16))
      .join("")
      .toUpperCase();
    host.storage.set("device", d);
  }
  return d;
}

// ── Requests ──

async function request(url, init) {
  const gen = epoch;
  let res;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(18000) });
  } catch (e) {
    throw fail("", tf("连不上网易云：{error}", { error: e.message || e }), true);
  }
  if (!res.ok) {
    throw fail("", tf("网易云请求失败（HTTP {status}）", { status: res.status }), res.status >= 500 || res.status === 429);
  }
  const body = await res.json();
  storeCookies(res.headers, gen);
  return body;
}

async function web(path, data = {}, method = "GET", allowed) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(data)) q.set(k, String(v));
  const csrf = cookies().__csrf;
  if (csrf && method === "POST") q.set("csrf_token", csrf);
  const r = await request(SITE + path + (method === "GET" && q.size ? `?${q}` : ""), {
    method,
    headers: {
      "User-Agent": UA,
      Referer: `${SITE}/`,
      Cookie: cookieHeader(),
      ...(method === "POST" ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
    },
    ...(method === "POST" ? { body: q.toString() } : {}),
  });
  return check(r, path, allowed);
}

async function eapi(path, data = {}, allowed) {
  const jar = cookies();
  const header = {
    osver: "Microsoft-Windows-10-Professional-build-19045-64bit",
    deviceId: deviceId(),
    os: "pc",
    appver: "3.1.17.204416",
    versioncode: "140",
    mobilename: "",
    buildver: String(Math.floor(Date.now() / 1000)),
    resolution: "1920x1080",
    channel: "netease",
    requestId: `${Date.now()}_${String(Math.floor(Math.random() * 1000)).padStart(4, "0")}`,
    __csrf: jar.__csrf || "",
  };
  for (const k of ["MUSIC_U", "NMTID"]) if (jar[k]) header[k] = jar[k];
  const text = JSON.stringify({ ...data, header, e_r: false });
  const digest = host.crypto.md5(`nobody${path}use${text}md5forencrypt`);
  const params = host.crypto
    .aesEcbEncrypt(EAPI_KEY, `${path}-36cd479b6b5-${text}-36cd479b6b5-${digest}`)
    .toUpperCase();
  const r = await request(EAPI + path.replace(/^\/api\//, "/eapi/"), {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "User-Agent": EAPI_UA,
      Cookie: Object.entries(header)
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
        .join("; "),
    },
    body: new URLSearchParams({ params }).toString(),
  });
  return check(r, path, allowed);
}

// ── NetEase objects → app objects ──

const https = (u) => String(u || "").replace(/^http:\/\//, "https://");

// Album covers are shown large on the now-playing screen, so they get 1024.
const ALBUM = 1024;

function pic(u, size = 512) {
  u = https(u);
  if (!u) return "";
  return /\.music\.126\.net\//.test(u) ? `${u.split("?")[0]}?param=${size}y${size}` : u;
}

const date = (ms) => (ms > 0 ? new Date(ms).toISOString().slice(0, 10) : "");

function toArtist(a = {}) {
  return {
    id: a.id ? String(a.id) : "",
    name: a.name || "",
    imageUrl: pic(a.img1v1Url && !/5639395138885805/.test(a.img1v1Url) ? a.img1v1Url : a.picUrl),
    following: !!a.followed,
  };
}

function toAlbum(a = {}) {
  return {
    id: a.id ? String(a.id) : "",
    name: a.name || "",
    imageUrl: pic(a.picUrl, ALBUM),
    artists: (a.artists || (a.artist ? [a.artist] : [])).map(toArtist),
    released: date(a.publishTime),
    saved: !!(a.isSub || a.subscribed),
    kind: a.type === "专辑" ? "album" : a.type === "EP" ? "ep" : a.type === "Single" || a.type === "EP/Single" ? "single" : a.type === "合集" ? "compilation" : "",
    trackCount: a.size || 0,
  };
}

function toTrack(t, priv = t.privilege) {
  return {
    id: String(t.id),
    name: t.name || "",
    artists: (t.ar || t.artists || []).map(toArtist),
    album: toAlbum(t.al || t.album),
    duration: t.dt ?? t.duration ?? 0,
    url: `${SITE}/song?id=${t.id}`,
    unavailable: priv ? priv.st < 0 || priv.pl <= 0 : false,
  };
}

function toPlaylist(p) {
  const a = me();
  return {
    id: String(p.id),
    name: p.name || "",
    imageUrl: pic(p.coverImgUrl || p.picUrl),
    description: p.description || p.copywriter || "",
    owner: (p.creator && p.creator.nickname) || "",
    trackCount: p.trackCount || 0,
    plays: p.playCount || 0,
    mine: !!a && String(p.creator && p.creator.userId) === a.id,
    saved: !!p.subscribed,
  };
}

// Song details with the account's playability; keeps the given order.
async function details(ids) {
  const out = [];
  for (let i = 0; i < ids.length; i += 400) {
    const batch = ids.slice(i, i + 400).map(String);
    const r = await eapi("/api/v3/song/detail", {
      c: JSON.stringify(batch.map((id) => ({ id: Number(id) }))),
    });
    const privs = new Map((r.privileges || []).map((p) => [String(p.id), p]));
    const songs = new Map((r.songs || []).map((t) => [String(t.id), toTrack(t, privs.get(String(t.id)))]));
    for (const id of batch) if (songs.has(id)) out.push(songs.get(id));
  }
  return out;
}

async function hydrate(songs) {
  if (!songs || !songs.length) return [];
  let full = [];
  try {
    full = await details(songs.map((s) => s.id));
  } catch {}
  const by = new Map(full.map((t) => [t.id, t]));
  return songs.map((s) => by.get(String(s.id)) || toTrack(s));
}

// ── Account ──

export async function account() {
  if (!cookies().MUSIC_U) return null;
  const gen = epoch;
  let r;
  try {
    r = await web("/api/nuser/account/get");
  } catch (e) {
    if (e.code === "signIn") return null;
    throw e;
  }
  if (gen !== epoch) return null;
  const p = r.profile;
  if (!p || !p.userId) {
    resetSession();
    return null;
  }
  const a = { id: String(p.userId), name: p.nickname || "", imageUrl: pic(p.avatarUrl, 256) };
  host.storage.set("account", a);
  return a;
}

let pending = null;

export function signIn() {
  if (!pending) pending = qrSignIn().finally(() => (pending = null));
  return pending;
}

async function qrSignIn() {
  resetSession();
  const gen = epoch;
  const live = () => {
    if (gen !== epoch) throw new Error(t("登录已取消"));
  };
  host.signInPrompt({ text: t("正在获取登录二维码…") });
  const key = (await eapi("/api/login/qrcode/unikey", { type: 3 })).unikey;
  if (!key) throw new Error(t("网易云没有返回登录二维码"));
  live();
  const qr = `${SITE}/login?codekey=${encodeURIComponent(key)}`;
  host.signInPrompt({ qr, text: t("用网易云音乐 App 扫码登录") });
  const started = Date.now();
  for (;;) {
    if (Date.now() - started > 240000) throw new Error(t("登录超时，请重试"));
    await new Promise((r) => setTimeout(r, 2000));
    live();
    const r = await eapi("/api/login/qrcode/client/login", { key, type: 3 }, [800, 801, 802, 803]);
    live();
    if (r.code === 800) throw new Error(t("二维码已过期，请重新登录"));
    if (r.code === 802) host.signInPrompt({ qr, text: t("已扫码，请在手机上确认登录") });
    if (r.code === 803) break;
  }
  const a = await account();
  if (!a) throw new Error(t("没有拿到登录状态，请重试"));
  return a;
}

export async function signOut() {
  const cookie = cookieHeader();
  resetSession();
  try {
    await fetch(`${SITE}/api/logout`, {
      method: "POST",
      headers: { "User-Agent": UA, Referer: `${SITE}/`, Cookie: cookie },
    });
  } catch {}
}

// ── Home ──
// The home page follows the phone app's own home feed (/api/homepage/block/page),
// plus 每日推荐, 私人漫游 and the charts, which the feed leaves out.

const RADAR = "3136952023"; // 私人雷达
const DAILY = "daily"; // 每日推荐不是真歌单，playlist() 里单独处理

const blockTitle = (b) => ((b.uiElement && b.uiElement.subTitle && b.uiElement.subTitle.title) || "").trim();
const resources = (b) => (b.creatives || []).flatMap((c) => c.resources || []);

// 雷达歌单的名字是「华语私人雷达 | 最懂你的华语推荐 每日更新35首」
function splitTitle(raw) {
  const s = String(raw || "").trim();
  const i = s.indexOf("|");
  return i > 0 ? [s.slice(0, i).trim(), s.slice(i + 1).trim()] : [s, ""];
}

function blockPlaylist(r, split = false) {
  const ui = r.uiElement || {};
  const ext = r.resourceExtInfo || {};
  const raw = (ui.mainTitle && ui.mainTitle.title) || "";
  const [name, subtitle] = split ? splitTitle(raw) : [raw.trim(), ""];
  return {
    id: String(r.resourceId),
    name,
    imageUrl: pic(ui.image && ui.image.imageUrl),
    subtitle,
    plays: ext.playCount || 0,
  };
}

// 普通歌单数据（/api/user/playlist 这类），名字按雷达歌单的规矩拆开。
function blockPlaylistOf(p) {
  const [name, subtitle] = splitTitle(p.name);
  return { id: String(p.id), name, imageUrl: pic(p.coverImgUrl), subtitle, plays: p.playCount || 0 };
}

function blockSong(r) {
  const ext = r.resourceExtInfo || {};
  const t = ext.songData || ext.song;
  if (!t) return null;
  const tr = toTrack(t, ext.songPrivilege);
  if (!tr.album.imageUrl) tr.album.imageUrl = pic(r.uiElement && r.uiElement.image && r.uiElement.image.imageUrl, ALBUM);
  return tr;
}

// A podcast episode plays like a song: its program's mainSong.
function blockVoice(r) {
  const ui = r.uiElement || {};
  const song = r.resourceExtInfo && r.resourceExtInfo.djProgram && r.resourceExtInfo.djProgram.mainSong;
  if (!song) return null;
  const t = toTrack(song);
  t.name = ((ui.mainTitle && ui.mainTitle.title) || t.name).trim();
  t.artists = [{ id: "", name: (ui.subTitle && ui.subTitle.title) || "" }];
  t.album = { ...t.album, imageUrl: pic(ui.image && ui.image.imageUrl) };
  t.showId = String(r.resourceId);
  return t;
}

async function feed() {
  const r = await eapi("/api/homepage/block/page", { refresh: false, cursor: "" });
  return (r.data && r.data.blocks) || [];
}

async function daily() {
  if (!cookies().MUSIC_U) return [];
  const r = await web("/api/v3/discovery/recommend/songs");
  return hydrate((r.data && r.data.dailySongs) || []);
}

async function recommended() {
  const r = await web("/api/personalized/playlist", { limit: 30 });
  return (r.result || []).map(toPlaylist);
}

async function charts() {
  const r = await web("/api/toplist/detail");
  return (r.list || [])
    .filter((x) => x.tracks && x.tracks.length)
    .slice(0, 4)
    .map((x) => ({
      ...toPlaylist(x),
      description: x.updateFrequency || "",
      tracks: x.tracks.slice(0, 3).map((t, i) => ({
        id: `${x.id}-${i}`,
        name: t.first || "",
        artists: [{ id: "", name: t.second || "" }],
      })),
    }));
}

async function radar() {
  try {
    const p = await playlistRaw(RADAR);
    const first = (p.tracks || [])[0];
    return {
      title: t("私人雷达"),
      subtitle: first ? tf("今天从「{name}」听起", { name: first.name }) : t("每天更新 35 首"),
      imageUrl: pic(p.coverImgUrl),
      playlist: RADAR,
    };
  } catch {
    return null;
  }
}

async function likedPlaylist() {
  const a = requireAccount();
  const r = await web("/api/user/playlist", { uid: a.id, limit: 1, offset: 0 });
  return (r.playlist || [])[0] || null;
}

export async function home() {
  const signedIn = !!cookies().MUSIC_U;
  const parts = await Promise.allSettled([
    daily(),
    signedIn ? radar() : null,
    signedIn ? likedPlaylist() : null,
    // 推荐流一回来就补「为你推荐」的歌曲详情，不等其他块
    feed().then(async (blocks) => {
      const style = blocks.find((b) => b.blockCode === "HOMEPAGE_BLOCK_STYLE_RCMD");
      const styled = style ? await hydrate(resources(style).map(blockSong).filter(Boolean)).catch(() => []) : [];
      return { blocks, styled };
    }),
    recommended(),
    charts(),
    signedIn ? station({ id: "heart" }) : null,
    signedIn ? officialRadars() : null,
  ]);
  const [songs, rad, likedList, fed, recs, tops, hearts, radars] = parts.map((p) =>
    p.status === "fulfilled" ? p.value : null,
  );
  const blocks = fed && fed.blocks;
  const sections = [];

  if (signedIn) {
    const modes = [];
    if (songs && songs.length)
      modes.push({
        title: t("每日推荐"),
        note: t("每天 6:00 更新"),
        subtitle: tf("从「{name}」听起", { name: songs[0].name }),
        tracks: songs,
        playlist: DAILY,
      });
    modes.push({ title: t("私人漫游"), subtitle: t("根据你的口味"), station: "fm" });
    if (rad) modes.push(rad);
    modes.push({
      title: t("心动模式"),
      subtitle: t("你的红心歌曲和更多相似推荐"),
      imageUrl: likedList ? pic(likedList.coverImgUrl) : "",
      station: "heart",
    });
    modes.push({ title: t("相似歌曲"), subtitle: t("从你正在听的歌开始"), station: "similar" });
    sections.push({ style: "modes", modes });
  }

  const by = new Map((blocks || []).map((b) => [b.blockCode, b]));
  const rcmd = by.get("HOMEPAGE_BLOCK_PLAYLIST_RCMD");
  const seen = new Set();
  const lists = [...(rcmd ? resources(rcmd).map((r) => blockPlaylist(r)) : []), ...(recs || [])].filter(
    (p) => p.id && !seen.has(p.id) && seen.add(p.id),
  );
  if (lists.length) sections.push({ title: t("推荐歌单"), style: "shelf", playlists: lists.slice(0, 24) });

  // 心动模式的推荐：红心歌曲和相似的歌
  if (hearts && hearts.tracks && hearts.tracks.length)
    sections.push({ title: t("你的红心歌曲和相似推荐"), style: "songs", tracks: hearts.tracks.slice(0, 24) });

  const style = by.get("HOMEPAGE_BLOCK_STYLE_RCMD");
  const styled = (fed && fed.styled) || [];
  if (styled.length) sections.push({ title: blockTitle(style) || t("为你推荐"), style: "songs", tracks: styled });

  // 首页只给 6 个按你口味起名的雷达歌单，再补上官方的全部雷达歌单（同一个歌单用首页给的名字）
  const mgc = by.get("HOMEPAGE_BLOCK_MGC_PLAYLIST");
  const radarSeen = new Set();
  const radarLists = [...(mgc ? resources(mgc).map((r) => blockPlaylist(r, true)) : []), ...(radars || [])].filter(
    (p) => p.id && !radarSeen.has(p.id) && radarSeen.add(p.id),
  );
  if (radarLists.length)
    sections.push({ title: (mgc && blockTitle(mgc)) || t("雷达歌单"), style: "shelf", playlists: radarLists });

  if (tops && tops.length) sections.push({ title: t("榜单精选"), style: "charts", playlists: tops });


  if (!sections.length) {
    const failed = parts.find((p) => p.status === "rejected");
    if (failed) throw failed.reason;
  }
  return { sections };
}

// 「云音乐官方歌单」账号下的雷达歌单（私人雷达、华语私人雷达、宝藏雷达…），
// 打开后的歌是按各人口味的。账号下的歌单很多，一次会话只取一次。
const OFFICIAL = "1463586082";
let officialCache = null;
function officialLists() {
  if (!officialCache) {
    officialCache = web("/api/user/playlist", { uid: OFFICIAL, limit: 1000, offset: 0 })
      .then((r) => r.playlist || [])
      .catch((e) => {
        officialCache = null;
        throw e;
      });
  }
  return officialCache;
}

async function officialRadars() {
  return (await officialLists()).filter((p) => /雷达/.test(p.name)).map(blockPlaylistOf);
}

// 发现页「官方歌单」：网易云客户端「精选」里那几张是按人挑的，接口没公开。
// 这里取官方账号最近更新、播放过百万的歌单，基本就是每周更新的那些（一周新歌、流行趋势…）。
async function officialPicks() {
  return (await officialLists())
    .filter((p) => !/雷达/.test(p.name) && p.playCount >= 1e6)
    .sort((a, b) => b.updateTime - a.updateTime)
    .slice(0, 18)
    .map(blockPlaylistOf);
}

// 发现页「最新音乐」，和客户端「精选」里的一样。
async function newSongs() {
  const r = await web("/api/personalized/newsong", { limit: 24 });
  const songs = (r.result || []).map((x) => x.song).filter(Boolean);
  return hydrate(songs);
}

// ── 发现 ──
// 搬自网易云客户端的「精选」：官方歌单、最新音乐，再加排行榜。
// 精选里的有声书和播客不是音乐，不搬。
// 发现页，照网易云客户端「精选」那一排 tab：精选、歌单广场、排行榜，
// 再加风格频道。page 是「tab:参数」，空的就是精选。
// 风格频道在客户端里是单独搭的页面，接口没公开，这里用同名的歌单分类代替。
const STYLES = [
  ["欧美", "欧美"], ["情歌", "浪漫"], ["出行", "旅行"], ["R&B", "R&B/Soul"], ["放松", "放松"],
  ["驾车", "驾车"], ["摇滚", "摇滚"], ["跑步", "运动"], ["说唱", "说唱"], ["电音", "电子"],
  ["OST", "影视原声"], ["舞蹈", "舞曲"], ["乡村乐", "乡村"], ["经典", "经典"], ["粤语", "粤语"],
  ["K-Pop", "韩语"], ["日语", "日语"], ["游戏", "游戏"], ["轻音乐", "轻音乐"], ["二次元", "ACG"],
  ["古典", "古典"], ["儿歌", "儿童"], ["爵士", "爵士"], ["民谣", "民谣"], ["拉丁", "拉丁"],
  ["国风", "古风"], ["蓝调", "蓝调"], ["乐器", "器乐"], ["华语", "华语"], ["专注", "学习"],
];

// 顶部分类卡：精选、歌单广场、排行榜，后面是风格频道。App 按名字给每张卡配圆点颜色。
const TABS = [["精选", "feature"], ["歌单广场", "square"], ["排行榜", "chart"], ...STYLES.map(([t]) => [t, `style:${t}`])];

async function topTabs(page) {
  return TABS.map(([title, p]) => ({ title: t(title), page: p, selected: p === page }));
}

export async function browse({ page = "" } = {}) {
  const [tab, ...rest] = String(page || "feature").split(":");
  const arg = rest.join(":");
  const at = tab === "style" ? `style:${arg || STYLES[0][0]}` : tab;
  const [tabs, body] = await Promise.all([
    topTabs(at),
    tab === "square" ? square(arg || "推荐")
    : tab === "chart" ? chartTab()
    : tab === "style" ? styleTab(arg || STYLES[0][0])
    : featureTab(),
  ]);
  return { tabs, ...body };
}

async function settled(jobs) {
  const parts = await Promise.allSettled(jobs);
  const out = parts.map((p) => (p.status === "fulfilled" ? p.value : null));
  if (out.every((x) => !x || !x.length)) {
    const failed = parts.find((p) => p.status === "rejected");
    if (failed) throw failed.reason;
  }
  return out;
}

async function featureTab() {
  const [lists, songs, tops] = await settled([officialPicks(), newSongs(), charts()]);
  const sections = [];
  if (lists && lists.length) sections.push({ title: t("官方歌单"), style: "shelf", playlists: lists });
  if (songs && songs.length) sections.push({ title: t("最新音乐"), style: "songs", tracks: songs });
  if (tops && tops.length) sections.push({ title: t("排行榜"), style: "charts", playlists: tops });
  return { sections };
}

// 歌单广场：一排常用分类，后面「更多分类」按 语种/风格/场景/情感/主题 分组。
const SQUARE = ["推荐", "官方", "精品", "华语", "流行", "摇滚", "民谣", "电子", "轻音乐"];
let catalogueCache = null;
function catalogue() {
  if (!catalogueCache) {
    catalogueCache = web("/api/playlist/catalogue").catch((e) => {
      catalogueCache = null;
      throw e;
    });
  }
  return catalogueCache;
}

async function square(cat) {
  const chip = (c) => ({ title: t(c), page: `square:${c}`, selected: c === cat });
  const [lists, cats] = await Promise.all([
    cat === "推荐" ? web("/api/personalized/playlist", { limit: 60 }).then((r) => r.result || [])
    : cat === "官方" ? officialLists().then((xs) => xs.filter((p) => !/雷达/.test(p.name)).sort((a, b) => b.playCount - a.playCount).slice(0, 60))
    : cat === "精品" ? web("/api/playlist/highquality/list", { cat: "全部", limit: 60 }).then((r) => r.playlists || [])
    : web("/api/playlist/list", { cat, order: "hot", limit: 60, offset: 0, total: true }).then((r) => r.playlists || []),
    catalogue().catch(() => null),
  ]);
  const row = SQUARE.map(chip);
  if (!SQUARE.includes(cat)) row.push(chip(cat));
  if (cats && cats.sub) {
    const groups = Object.entries(cats.categories || {}).map(([k, title]) => ({
      title: t(title),
      options: cats.sub.filter((x) => String(x.category) === k).map((x) => chip(x.name)),
    }));
    row.push({ title: t("更多分类"), page: "", groups });
  }
  return { filters: [row], sections: [{ title: "", style: "grid", playlists: lists.map(toPlaylist) }] };
}

// 排行榜：官方榜带前三名，其余分组只有封面。
async function chartTab() {
  const r = await web("/api/toplist/detail/v2");
  const sections = [];
  for (const g of r.data || []) {
    const list = (g.list || []).filter((x) => x.id && x.targetType === "PLAYLIST");
    if (!list.length) continue;
    if (g.displayType === "TOP_3") {
      sections.push({
        title: g.name,
        style: "charts",
        playlists: list.map((x) => ({
          id: String(x.id),
          name: x.name,
          imageUrl: pic(x.coverUrl),
          description: x.updateFrequency || "",
          tracks: (x.tracks || []).slice(0, 3).map((t, i) => ({ id: `${x.id}-${i}`, name: t.first || "", artists: [{ id: "", name: t.second || "" }] })),
        })),
      });
    } else {
      sections.push({
        title: g.name,
        style: "grid",
        playlists: list.map((x) => ({ id: String(x.id), name: x.name, imageUrl: pic(x.coverUrl || x.firstCoverUrl), subtitle: x.updateFrequency || "" })),
      });
    }
  }
  return { sections };
}

async function styleTab(name) {
  const cat = (STYLES.find(([t]) => t === name) || [name, name])[1];
  const [best, hot] = await settled([
    web("/api/playlist/highquality/list", { cat, limit: 18 }).then((r) => (r.playlists || []).map(toPlaylist)),
    web("/api/playlist/list", { cat, order: "hot", limit: 48, offset: 0, total: true }).then((r) => (r.playlists || []).map(toPlaylist)),
  ]);
  const sections = [];
  if (best && best.length) sections.push({ title: t("精品歌单"), style: "shelf", playlists: best });
  if (hot && hot.length) sections.push({ title: t("热门歌单"), style: "grid", playlists: hot });
  return { sections };
}

// ── Stations ──
// fm: 私人漫游. heart: 心动模式, from the seed song (or a random liked one).
// similar: songs like the seed (or the last played one).

async function seedSong(seed) {
  if (seed) return String(seed);
  const r = await recent();
  if (r.length) return r[0].id;
  const ids = await likedIds();
  return ids[Math.floor(Math.random() * ids.length)];
}

export async function station({ id, seed = "" }) {
  requireAccount();
  if (id === "fm") {
    const r = await web("/api/v1/radio/get");
    return { tracks: await hydrate(r.data || []), more: true };
  }
  if (id === "heart" || id === "similar") {
    // 红心歌单和红心歌曲 id 互不依赖，一起取
    const [list, ids] = await Promise.all([likedPlaylist(), likedIds()]);
    // 心动模式从红心歌曲里挑起点；相似歌曲接着当前（或最近）这首放
    const song =
      id === "similar"
        ? await seedSong(seed)
        : seed && ids.includes(String(seed))
          ? String(seed)
          : ids[Math.floor(Math.random() * ids.length)];
    if (!list || !song) return { tracks: [], more: false };
    const r = await web(
      "/api/playmode/intelligence/list",
      { songId: song, type: "fromPlayOne", playlistId: list.id, startMusicId: song, count: 1 },
      "POST",
    );
    // recommended: false 的是红心歌单里的歌；相似歌曲只要推荐的
    const songs = (r.data || []).filter((x) => x.songInfo && (id === "heart" || x.recommended)).map((x) => x.songInfo);
    return { tracks: await hydrate(songs), more: true };
  }
  throw fail("unsupported", t("没有这个电台"));
}

// Not for this station any more. Only 私人漫游 has a trash list on NetEase.
export async function dislike({ id, station: from = "" }) {
  requireAccount();
  if (from === "fm") await web("/api/radio/trash/add", { alg: "RT", songId: id, time: 25 }, "POST");
}

// ── Search ──

const SEARCH = {
  tracks: [1, "songCount", "songs"],
  albums: [10, "albumCount", "albums"],
  artists: [100, "artistCount", "artists"],
  playlists: [1000, "playlistCount", "playlists"],
};

// 热门搜索：词，加上网易云给的一句说明（大多是空的）。
export async function hotSearches() {
  const r = await web("/api/hotsearchlist/get", {});
  return (r.data || []).map((x) => ({ word: x.searchWord || "", hint: (x.content || "").trim() })).filter((x) => x.word);
}

export async function search({ query, kind = "tracks", offset = 0 }) {
  const shape = SEARCH[kind];
  if (!shape) return { more: false };
  query = String(query || "").trim();
  if (!query) return { [kind]: [], more: false };
  const r =
    (await web("/api/cloudsearch/pc", { s: query, type: shape[0], limit: PAGE, offset, total: true })).result || {};
  const raw = r[shape[2]] || [];
  // cloudsearch 的歌曲已经带专辑、歌手、时长和版权（privilege），不用再请求歌曲详情
  const items = raw.map(kind === "tracks" ? (t) => toTrack(t) : kind === "albums" ? toAlbum : kind === "artists" ? toArtist : toPlaylist);
  const total = r[shape[1]] || 0;
  return { [kind]: items, total, more: raw.length > 0 && offset + raw.length < total };
}

export async function suggest({ query }) {
  if (!String(query || "").trim()) return [];
  const r = (await web("/api/search/suggest/web", { s: query })).result || {};
  const names = (r.order || ["songs", "artists", "albums", "playlists"]).flatMap((k) =>
    (r[k] || []).map((x) => x.name),
  );
  return [...new Set(names.filter(Boolean))].slice(0, 12);
}

// ── Albums, artists, playlists ──

export async function album({ id }) {
  const r = await web(`/api/v1/album/${id}`);
  if (!r.album) throw fail("unavailable", t("找不到这张专辑"));
  const album = toAlbum(r.album);
  // 专辑详情里没有「是否已收藏」，登录了就另查一次
  if (me()) {
    const d = await web("/api/album/detail/dynamic", { id }).catch(() => null);
    if (d) album.saved = !!d.isSub;
  }
  return { album, tracks: await hydrate(r.songs || []) };
}

export async function artist({ id }) {
  if (!/^\d+$/.test(String(id)) || String(id) === "0") throw fail("unavailable", t("找不到这位歌手"));
  const [d, albums] = await Promise.all([web(`/api/v1/artist/${id}`), artistAlbums(id)]);
  if (!d.artist) throw fail("unavailable", t("找不到这位歌手"));
  let related = [];
  if (cookies().MUSIC_U) {
    try {
      related = ((await web("/api/discovery/simiArtist", { artistid: id })).artists || []).map(toArtist);
    } catch {}
  }
  return { artist: toArtist(d.artist), tracks: await hydrate(d.hotSongs || []), albums, related };
}

async function artistAlbums(id) {
  const out = [];
  for (let offset = 0; offset < 1000; offset += 100) {
    const r = await web(`/api/artist/albums/${id}`, { limit: 100, offset });
    out.push(...(r.hotAlbums || []).map(toAlbum));
    if (!r.more || !(r.hotAlbums || []).length) break;
  }
  return out;
}

async function playlistRaw(id) {
  const r = await web("/api/v6/playlist/detail", { id, n: 1000 });
  if (!r.playlist || String(r.playlist.id) !== String(id)) throw fail("unavailable", t("歌单不存在或是私密歌单"));
  return r.playlist;
}

export async function playlist({ id }) {
  if (id === DAILY) {
    const tracks = await daily();
    return {
      id: DAILY,
      name: t("每日推荐"),
      description: t("根据你的口味生成，每天 6:00 更新"),
      imageUrl: tracks.length ? pic(tracks[0].album.imageUrl) : "",
      owner: t("网易云音乐"),
      trackCount: tracks.length,
      tracks,
    };
  }
  const p = await playlistRaw(id);
  const ids = (p.trackIds && p.trackIds.length ? p.trackIds : p.tracks || []).map((t) => String(t.id));
  const first = new Map((p.tracks || []).map((t) => [String(t.id), toTrack(t)]));
  const full = new Map((await details(ids)).map((t) => [t.id, t]));
  // trackIds 里的 at 是加进歌单的时间（毫秒）
  const at = new Map((p.trackIds || []).map((t) => [String(t.id), t.at]));
  const tracks = ids
    .map((i) => {
      const t = full.get(i) || first.get(i);
      return t && at.get(i) ? { ...t, added: new Date(at.get(i)).toISOString() } : t;
    })
    .filter(Boolean);
  return { ...toPlaylist(p), tracks };
}

async function userPlaylists() {
  const a = requireAccount();
  const all = [];
  for (let offset = 0; ; offset += 200) {
    const r = await web("/api/user/playlist", { uid: a.id, limit: 200, offset });
    all.push(...(r.playlist || []));
    if (!r.more || !(r.playlist || []).length) return all;
  }
}

export async function playlists() {
  return (await userPlaylists()).map(toPlaylist);
}

export async function savePlaylist({ id, on }) {
  requireAccount();
  await eapi(`/api/playlist/${on ? "subscribe" : "unsubscribe"}`, { id });
}

export async function createPlaylist({ name }) {
  requireAccount();
  const r = await eapi("/api/playlist/create", { name: String(name).trim(), privacy: "0", type: "NORMAL" });
  return { ...toPlaylist(r.playlist || { id: r.id, name }), mine: true };
}

export async function renamePlaylist({ id, name }) {
  requireAccount();
  await eapi("/api/playlist/update/name", { id, name: String(name).trim() });
}

export async function deletePlaylist({ id }) {
  requireAccount();
  await eapi("/api/playlist/remove", { ids: JSON.stringify([Number(id)]) });
}

async function manipulate(op, pid, trackIds) {
  requireAccount();
  const ids = trackIds.map(Number);
  if (!ids.length) return;
  const send = (items) =>
    eapi("/api/playlist/manipulate/tracks", { op, pid, trackIds: JSON.stringify(items), imme: "true" }, [200, 502, 512]);
  let r = await send(ids);
  if (r.code === 512) r = await send([...ids, ...ids]);
  if (r.code === 502) throw new Error(t("歌曲已经在歌单里了"));
  check(r, "/api/playlist/manipulate/tracks");
}

export const addToPlaylist = ({ id, trackIds }) => manipulate("add", id, trackIds);
export const removeFromPlaylist = ({ id, trackIds }) => manipulate("del", id, trackIds);

// ── Likes, saved albums, followed artists ──

async function likedIds(fresh = false) {
  const a = requireAccount();
  if (!fresh && likedCache && Date.now() - likedCache.time < 60000) return likedCache.ids;
  const r = await eapi("/api/song/like/get", { uid: a.id });
  likedCache = { time: Date.now(), ids: (r.ids || []).map(String) };
  return likedCache.ids;
}

export async function liked({ offset = 0 } = {}) {
  const ids = await likedIds(offset === 0);
  return { tracks: await details(ids.slice(offset, offset + PAGE)), more: offset + PAGE < ids.length };
}

export async function isLiked({ ids }) {
  const out = Object.fromEntries(ids.map((i) => [i, false]));
  if (!me()) return out;
  const have = new Set(await likedIds());
  for (const i of ids) out[i] = have.has(String(i));
  return out;
}

export async function like({ id, on }) {
  requireAccount();
  await eapi("/api/song/like", { trackId: String(id), like: !!on, alg: "itembased", time: "3" });
  likedCache = null;
}

async function sublist(path, offset, limit = PAGE) {
  requireAccount();
  return web(path, { limit, offset, total: true });
}

export async function savedAlbums({ offset = 0 } = {}) {
  const r = await sublist("/api/album/sublist", offset);
  return { albums: (r.data || []).map((a) => ({ ...toAlbum(a), saved: true })), more: !!r.hasMore };
}

export async function saveAlbum({ id, on }) {
  requireAccount();
  await eapi(`/api/album/${on ? "sub" : "unsub"}`, { id });
}

export async function followedArtists({ offset = 0, limit = PAGE } = {}) {
  if (!me()) return { artists: [], more: false };
  const r = await sublist("/api/artist/sublist", offset, limit);
  return { artists: (r.data || []).map((a) => ({ ...toArtist(a), following: true })), more: !!r.hasMore };
}

export async function followArtist({ id, on }) {
  requireAccount();
  await web(`/api/artist/${on ? "sub" : "unsub"}`, { artistId: id, artistIds: `[${id}]` }, "POST");
}

// The account's whole library, page by page.
export async function library({ kind, offset = 0 }) {
  if (!me()) return { more: false };
  if (kind === "tracks") {
    const ids = await likedIds(offset === 0);
    return {
      tracks: await details(ids.slice(offset, offset + LIBRARY_PAGE)),
      more: offset + LIBRARY_PAGE < ids.length,
    };
  }
  if (kind === "albums") {
    const r = await sublist("/api/album/sublist", offset, 100);
    return { albums: (r.data || []).map((a) => ({ ...toAlbum(a), saved: true })), more: !!r.hasMore };
  }
  // Hosts before 3.2 request followed artists through library.
  if (kind === "artists") return followedArtists({ offset, limit: 100 });
  if (kind === "playlists") {
    return { playlists: offset ? [] : await playlists(), more: false };
  }
  return { more: false };
}

// ── Listening ──

export async function recent() {
  if (!me()) return [];
  const r = await eapi("/api/play-record/song/list", { limit: 100 });
  return hydrate(((r.data && r.data.list) || []).map((x) => x.data).filter(Boolean));
}

// ── Profile ──

const VIP = { 11: "黑胶 VIP", 10: "豪华 VIP" };

// Play counts of the account's most played songs: type 1 is the last week, 0 is all time.
async function playRecord(uid, type) {
  const r = await web("/api/v1/play/record", { uid, type }, "POST");
  return ((type === 1 ? r.weekData : r.allData) || []).filter((x) => x && x.song);
}

const count = async (run) => {
  try {
    return await run();
  } catch {
    return null;
  }
};

export async function profile() {
  const a = requireAccount();
  const [detail, week, all, likes, albums, mine] = await Promise.all([
    web(`/api/v1/user/detail/${a.id}`),
    count(() => playRecord(a.id, 1)),
    count(() => playRecord(a.id, 0)),
    count(async () => (await likedIds()).length),
    count(async () => (await sublist("/api/album/sublist", 0, 1)).count ?? null),
    count(async () => (await userPlaylists()).map(toPlaylist).filter((p) => p.mine)),
  ]);
  const p = detail.profile || {};
  const days = detail.createDays || 0;

  // 最常听的艺人：所有时间的听歌排行里按次数加起来
  const plays = new Map();
  for (const x of all || []) {
    for (const ar of x.song.ar || []) {
      if (!ar.id) continue;
      const cur = plays.get(ar.id) || { artist: toArtist(ar), plays: 0 };
      cur.plays += x.playCount || 0;
      plays.set(ar.id, cur);
    }
  }
  const topArtists = [...plays.values()].sort((x, y) => y.plays - x.plays).slice(0, 5);
  const artistIds = topArtists.map((x) => x.artist.id);
  if (artistIds.length) {
    // 听歌排行里的艺人没有头像，再查一次
    const pics = await count(async () =>
      Promise.all(artistIds.map((id) => web(`/api/artist/head/info/get`, { id }).then((r) => r.data && r.data.artist))),
    );
    for (const [i, ar] of (pics || []).entries()) {
      if (ar && ar.avatar) topArtists[i].artist.imageUrl = pic(ar.avatar);
    }
  }

  const ranked = week && week.length ? week : all || [];
  const top = (await hydrate(ranked.slice(0, 10).map((x) => x.song))).map((t, i) => ({
    ...t,
    plays: ranked[i].playCount || 0,
  }));

  return {
    name: p.nickname || a.name,
    imageUrl: pic(p.avatarUrl, 256) || a.imageUrl,
    signature: p.signature || "",
    badges: [detail.level ? `Lv.${detail.level}` : "", VIP[p.vipType] ? t(VIP[p.vipType]) : p.vipType > 0 ? "VIP" : ""].filter(Boolean),
    facts: [
      ...(days ? [{ label: t("加入"), value: tf("第 {days} 天", { days: String(days).replace(/\B(?=(\d{3})+(?!\d))/g, ",") }) }] : []),
      { label: t("关注"), value: String(p.follows ?? 0) },
      { label: t("粉丝"), value: String(p.followeds ?? 0) },
    ],
    stats: [
      { label: t("累计听歌"), value: detail.listenSongs || 0, unit: t("首") },
      ...(likes != null ? [{ label: t("喜欢的歌曲"), value: likes, unit: t("首"), link: "songs" }] : []),
      ...(albums != null ? [{ label: t("收藏"), value: albums, unit: t("张专辑"), link: "albums" }] : []),
    ],
    topArtists,
    topTracks: { title: t(week && week.length ? "最近一周最常听" : "最常听"), tracks: top },
    playlists: mine || [],
  };
}

export async function similar({ id }) {
  const r = await web("/api/v1/discovery/simiSong", { songid: id, limit: 50, offset: 0 });
  return hydrate(r.songs || []);
}

// ── Comments ──

const thread = (id) => `R_SO_4_${id}`;
const COMMENT_PAGE = 30;

function toComment(c = {}) {
  const u = c.user || {};
  const r = (c.beReplied || [])[0];
  return {
    id: String(c.commentId),
    text: c.content || "",
    time: c.time || 0,
    likes: c.likedCount || 0,
    liked: !!c.liked,
    user: { id: String(u.userId || ""), name: u.nickname || "", imageUrl: u.avatarUrl ? pic(u.avatarUrl, 96) : "" },
    replyTo: r && r.user
      ? { id: String(r.beRepliedCommentId || ""), user: { name: r.user.nickname || "" }, text: r.content || t("（该评论已删除）") }
      : null,
  };
}

export async function comments({ id, sort = "hot", offset = 0 }) {
  if (host.setting("showComments") !== "true") return { comments: [], total: 0, more: false };
  if (sort === "hot") {
    const r = await web(`/api/v1/resource/hotcomments/${thread(id)}`, { limit: COMMENT_PAGE, offset });
    return { comments: (r.hotComments || []).map(toComment), total: r.total || 0, more: !!r.hasMore };
  }
  const r = await web(`/api/v1/resource/comments/${thread(id)}`, { limit: COMMENT_PAGE, offset });
  return { comments: (r.comments || []).map(toComment), total: r.total || 0, more: !!r.more };
}

export async function postComment({ id, text, replyTo = "" }) {
  requireAccount();
  const data = { threadId: thread(id), content: text };
  if (replyTo) data.commentId = replyTo;
  const r = await web(`/api/resource/comments/${replyTo ? "reply" : "add"}`, data, "POST");
  return r.comment ? toComment(r.comment) : null;
}

export async function likeComment({ id, commentId, on }) {
  requireAccount();
  await web(`/api/v1/comment/${on ? "like" : "unlike"}`, { threadId: thread(id), commentId }, "POST");
}

const BITRATE = { standard: 128000, higher: 192000, exhigh: 320000, lossless: 999000, hires: 999000 };

// url/v1 返回 -460 后到这个时间之前不再试它。
let v1BlockedUntil = 0;

// 自动：要 320k，网易云会按账号权限给能给的最高音质。
export async function stream({ id }) {
  let level = host.setting("quality") || "exhigh";
  if (!LEVELS.includes(level)) level = "exhigh";
  const ids = `[${id}]`;
  let r;
  // url/v1 often answers -460 for this client every time; retrying it just adds
  // ~2s per song. One try, then the old endpoint, and skip v1 for a while.
  if (Date.now() >= v1BlockedUntil) {
    try {
      r = await eapi("/api/song/enhance/player/url/v1", {
        ids,
        level,
        encodeType: level === "lossless" || level === "hires" ? "flac" : "mp3",
      });
    } catch (e) {
      if (!e.transient) throw e;
      v1BlockedUntil = Date.now() + 10 * 60000;
    }
  }
  if (!r) r = await retry(() => eapi("/api/song/enhance/player/url", { ids, br: BITRATE[level] }), 2);
  const item = (r.data || []).find((x) => String(x.id) === String(id)) || (r.data || [])[0];
  if (!item || !item.url || item.freeTrialInfo != null) {
    throw fail("unavailable", t("这首歌放不了完整版（可能需要 VIP 或单独购买）"));
  }
  return {
    url: https(item.url),
    type: String(item.type || "mp3").toLowerCase(),
    quality: item.level || level,
    size: item.size || 0,
    headers: { "User-Agent": UA, Referer: `${SITE}/` },
  };
}

export async function lyrics({ id }) {
  const r = await web("/api/song/lyric", { id, lv: 1, tv: -1 });
  return {
    lrc: (r.lrc && r.lrc.lyric) || "",
    translation: (r.tlyric && r.tlyric.lyric) || "",
  };
}

// ── Track menu ──
// 加到歌曲右键菜单里的条目。应用自带的「播放相似歌曲」只有几首，换成相似歌曲电台。

export function trackMenu() {
  return {
    hide: ["similar"],
    items: [
      { id: "similar", title: t("相似歌曲电台"), icon: "broadcast" },
      { id: "link", title: t("复制链接"), icon: "arrow-right" },
    ],
  };
}

export async function menuAction({ id, track }) {
  const sid = String((track && track.id) || "");
  if (id === "similar") return { station: { id: "similar", seed: sid }, name: t("相似歌曲") };
  if (id === "link") return { copy: `https://music.163.com/song?id=${sid}`, toast: t("链接已复制") };
  return {};
}
