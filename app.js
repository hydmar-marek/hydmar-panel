// HYDMAR AI - panel (wersja TEST). Laczy sie WYLACZNIE z API Supabase projektu z konfiguracja.js
// kluczem publicznym (publishable/anon). Uprawnienia egzekwuje baza (RLS + czy_marek() wymagajace aal2):
// panel tylko wyswietla odpowiedni stan. Brak bibliotek zewnetrznych, brak service_role.
{
"use strict";
const CFG = window.HYDMAR_KONFIG || {};
const URL_API = String(CFG.supabaseUrl || "").replace(/\/+$/, "");
const KLUCZ = String(CFG.kluczPubliczny || "");
const SESJA = "hydmar_panel_sesja_v1";       // sessionStorage: wylogowanie po zamknieciu karty / przegladarki
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

function bladKonfiguracji() {
  if (!/^https:\/\/[a-z0-9]{20}\.supabase\.co$/.test(URL_API) && !CFG.lokalnyTest) return "Nieprawidłowy adres Supabase w konfiguracji.";
  if (KLUCZ.startsWith("sb_secret_")) return "W konfiguracji jest klucz SECRET. Panel odmawia działania.";
  if (KLUCZ.startsWith("eyJ")) { const c = jwt(KLUCZ); if (!c || c.role !== "anon") return "Klucz w konfiguracji nie jest kluczem publicznym (anon)."; }
  else if (!KLUCZ.startsWith("sb_publishable_")) return "Brak publicznego klucza Supabase w konfiguracji.";
  return "";
}
function jwt(t) { try { const p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); return JSON.parse(decodeURIComponent(escape(atob(p + "===".slice((p.length + 3) % 4))))); } catch (e) { return null; } }

// ---------------------------------------------------------------- sesja i API
let S = czytajSesje();
function czytajSesje() { try { return JSON.parse(sessionStorage.getItem(SESJA)) || null; } catch (e) { return null; } }
function zapiszSesje(s) { S = s; try { s ? sessionStorage.setItem(SESJA, JSON.stringify(s)) : sessionStorage.removeItem(SESJA); } catch (e) {} }
function zTokenu(j) { return { access: j.access_token, refresh: j.refresh_token, exp: Math.floor(Date.now() / 1000) + (j.expires_in || 3600) }; }
const claims = () => (S && jwt(S.access)) || {};
const rola = () => (claims().app_metadata || {}).hydmar_rola || "";
const aal2 = () => claims().aal === "aal2";

async function zapytanie(sciezka, { metoda = "GET", body, auth = true, naglowki = {} } = {}) {
  if (auth && S && S.exp - Date.now() / 1000 < 60) await odswiez();
  const h = { apikey: KLUCZ, "Content-Type": "application/json", ...naglowki };
  if (auth && S) h.Authorization = "Bearer " + S.access;
  let o;
  try { o = await fetch(URL_API + sciezka, { method: metoda, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }); }
  catch (e) { throw new Error("Brak połączenia z bazą. Sprawdź internet i spróbuj ponownie."); }
  const tekst = await o.text(); let j = null; try { j = tekst ? JSON.parse(tekst) : null; } catch (e) {}
  if (o.status === 401 && auth && S) { zapiszSesje(null); start(); throw new Error("Sesja wygasła. Zaloguj się ponownie."); }
  if (!o.ok) { const e = new Error(komunikat(o.status, j)); e.status = o.status; throw e; }
  return j;
}
function komunikat(kod, j) {
  const m = (j && (j.msg || j.message || j.error_description || j.error)) || "";
  if (/invalid login credentials/i.test(m)) return "Nieprawidłowy e-mail lub hasło.";
  if (/invalid totp|invalid code|mfa/i.test(m)) return "Nieprawidłowy kod z aplikacji. Spróbuj ponownie.";
  if (kod === 403 || /row-level security|permission denied/i.test(m)) return "Baza odmówiła zapisu (brak uprawnień). Do zapisu potrzebny jest kod MFA.";
  if (kod === 429) return "Zbyt wiele prób. Odczekaj chwilę.";
  return "Błąd bazy (" + kod + "). Spróbuj ponownie.";
}
async function odswiez() {
  try { const j = await zapytanie("/auth/v1/token?grant_type=refresh_token", { metoda: "POST", body: { refresh_token: S.refresh }, auth: false }); zapiszSesje(zTokenu(j)); }
  catch (e) { zapiszSesje(null); }
}

// ---------------------------------------------------------------- logowanie i MFA
function ekranLogowania(blad = "") {
  $("#ekran").innerHTML = `<div class="wejscie"><form class="card fl" id="f-log" novalidate>
   <div class="logo"><svg width="34" height="34" viewBox="0 0 34 34" aria-hidden="true"><rect width="34" height="34" rx="9" fill="#c26a32"/><path d="M17 6c4.5 6 7.5 10 7.5 13.5a7.5 7.5 0 0 1-15 0C9.5 16 12.5 12 17 6z" fill="#fff"/></svg><div><b>HYDMAR AI</b><small>wersja TEST · dane fikcyjne</small></div></div>
   <h1>Zaloguj się</h1><p class="info">Konto testowe Marka. Do dodawania i edycji potrzebny będzie kod z aplikacji uwierzytelniającej.</p>
   <label>E-mail<input id="l-email" type="email" autocomplete="username" required></label>
   <label>Hasło<input id="l-haslo" type="password" autocomplete="current-password" required></label>
   <p class="err" id="l-blad" ${blad ? "" : "hidden"}>${esc(blad)}</p>
   <button class="btn p" id="l-ok">Zaloguj</button></form></div>`;
  $("#l-email").focus();
  $("#f-log").onsubmit = async e => {
    e.preventDefault(); const b = $("#l-ok"); b.disabled = true; b.textContent = "Logowanie…";
    try {
      const j = await zapytanie("/auth/v1/token?grant_type=password", { metoda: "POST", body: { email: $("#l-email").value.trim(), password: $("#l-haslo").value }, auth: false });
      zapiszSesje(zTokenu(j)); $("#l-haslo").value = ""; await poZalogowaniu();
    } catch (er) { ekranLogowania(er.message); }
  };
}
async function poZalogowaniu() {
  if (rola() !== "marek") { const r = rola(); zapiszSesje(null); return ekranLogowania(r === "mcp" ? "Konto techniczne MCP nie loguje się do panelu." : "To konto nie ma dostępu do panelu HYDMAR."); }
  if (!aal2()) return ekranMfa();
  uruchomPanel();
}
async function czynnikTotp() {
  const u = await zapytanie("/auth/v1/user");
  return (u.factors || []).find(f => f.factor_type === "totp" && f.status === "verified");
}
async function ekranMfa(blad = "") {
  let f = null; try { f = await czynnikTotp(); } catch (e) {}
  $("#ekran").innerHTML = `<div class="wejscie"><form class="card fl" id="f-mfa" novalidate>
   <h1>Kod z aplikacji</h1><p class="info">${f ? "Wpisz 6-cyfrowy kod z aplikacji uwierzytelniającej (HYDMAR TEST). Bez kodu panel działa tylko do podglądu." : "To konto nie ma skonfigurowanego MFA. Panel będzie działał tylko do podglądu."}</p>
   ${f ? `<label>Kod<input id="m-kod" class="kod" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]*"></label>` : ""}
   <p class="err" id="m-blad" ${blad ? "" : "hidden"}>${esc(blad)}</p>
   ${f ? `<button class="btn p" id="m-ok">Potwierdź</button>` : ""}<button class="btn" type="button" id="m-pomin">Tylko podgląd</button></form></div>`;
  $("#m-pomin").onclick = uruchomPanel;
  if (!f) return;
  $("#m-kod").focus();
  $("#f-mfa").onsubmit = async e => {
    e.preventDefault(); const kod = $("#m-kod").value.replace(/\D/g, "");
    if (kod.length !== 6) return ekranMfa("Kod ma 6 cyfr.");
    try {
      const c = await zapytanie(`/auth/v1/factors/${encodeURIComponent(f.id)}/challenge`, { metoda: "POST", body: {} });
      const j = await zapytanie(`/auth/v1/factors/${encodeURIComponent(f.id)}/verify`, { metoda: "POST", body: { challenge_id: c.id, code: kod } });
      zapiszSesje(zTokenu(j)); uruchomPanel();
    } catch (er) { ekranMfa(er.message); }
  };
}
async function wyloguj() {
  try { await zapytanie("/auth/v1/logout", { metoda: "POST" }); } catch (e) {}
  zapiszSesje(null); K = []; ekranLogowania();
}

// ---------------------------------------------------------------- dane
let K = [], widok = "pulpit", filtr = "wszyscy", szukaj = "", cofnij = null, ostatnie = 0;
const POLA = "id,typ,imie_nazwisko,firma,nip,telefon,email,adres,zrodlo,zgoda_rodo,notatki,aktywny,created_at,updated_at";
async function pobierzKlientow() {
  K = await zapytanie(`/rest/v1/klienci?select=${POLA}&aktywny=eq.true&order=created_at.desc`) || [];
  ostatnie = Date.now();
}
const nazwa = k => k.typ === "firma" ? (k.firma || "") : (k.imie_nazwisko || "");
const inicjaly = k => nazwa(k).split(/\s+/).filter(Boolean).slice(0, 2).map(s => s[0]).join("").toUpperCase() || "?";
const data = s => new Date(s).toLocaleDateString("pl-PL", { day: "numeric", month: "short", year: "numeric" });

// ---------------------------------------------------------------- widoki
const IKONY = {
  pulpit: '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
  klienci: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.8c1.9.7 3.1 2.4 3.5 5.2"/>',
  oferty: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h7M9 17h5"/>',
  kalendarz: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  realizacje: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2"/><path d="M21 17l-5-5-8 7"/>',
  cennik: '<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="8.5" r="1.5"/>'};
const MENU = [["pulpit", "Pulpit"], ["klienci", "Klienci"], ["oferty", "Oferty"], ["kalendarz", "Kalendarz", 1], ["realizacje", "Realizacje", 1], ["cennik", "Cennik", 1]];
function uruchomPanel() {
  const em = esc(claims().email || "");
  $("#ekran").innerHTML = `<div class="app"><nav class="side" aria-label="Menu główne">
   <div class="logo"><svg width="34" height="34" viewBox="0 0 34 34" aria-hidden="true"><rect width="34" height="34" rx="9" fill="#c26a32"/><path d="M17 6c4.5 6 7.5 10 7.5 13.5a7.5 7.5 0 0 1-15 0C9.5 16 12.5 12 17 6z" fill="#fff"/></svg><div><b>HYDMAR AI</b><small>panel firmy</small></div></div>
   <div class="nav" id="nav">${MENU.map(([v, t, w]) => `<a href="#${v}" data-v="${v}" class="${w ? "off" : ""}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${IKONY[v]}</svg>${t}${w ? "<em>wkrótce</em>" : ""}</a>`).join("")}</div>
   <div class="env"><b>TEST</b> baza HYDMAR TEST<div class="konto"><span>${em}</span><button id="wyloguj">Wyloguj</button></div></div></nav>
   <div><header class="top"><b>HYDMAR AI</b><button id="wyloguj2">Wyloguj</button></header><main id="main"><div class="ladowanie">Pobieranie klientów…</div></main></div></div>`;
  $("#wyloguj").onclick = wyloguj; $("#wyloguj2").onclick = wyloguj;
  trasa(true);
}
function pasekMfa() {
  return aal2() ? "" : `<div class="pasek"><span><b>Tryb podglądu.</b> Dodawanie i edycja wymagają kodu MFA – baza odrzuci zapis bez niego.</span><button class="btn" data-mfa>Podaj kod</button></div>`;
}
const przyciskDodaj = () => `<button class="btn p" data-dodaj ${aal2() ? "" : "disabled title=\"Wymaga kodu MFA\""}><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 5v14M5 12h14"/></svg>Dodaj klienta</button>`;
const wiersz = (k, z) => `<${z ? "button" : "li"} class="${z ? "row" : ""}" ${z ? `data-id="${esc(k.id)}"` : ""}><span class="av ${k.typ === "firma" ? "f" : ""}">${esc(inicjaly(k))}</span><span class="who"><b>${esc(nazwa(k))}</b><small>${esc(k.telefon || "bez telefonu")}${k.adres ? " · " + esc(k.adres) : ""}</small></span>${z ? `<span class="c">${esc(k.adres || "–")}</span><span class="c">${esc(k.zrodlo || "–")}</span><span class="tag ${k.zgoda_rodo ? "" : "n"}">${k.zgoda_rodo ? "RODO" : "brak RODO"}</span>` : ""}</${z ? "button" : "li"}>`;

function pulpit() {
  const teraz = new Date();
  const ten = K.filter(k => { const d = new Date(k.created_at); return d.getMonth() === teraz.getMonth() && d.getFullYear() === teraz.getFullYear(); }).length;
  const bezRodo = K.filter(k => !k.zgoda_rodo).length, g = teraz.getHours();
  return `${pasekMfa()}<div class="head"><div><h1>${g < 12 ? "Dzień dobry" : g < 18 ? "Cześć" : "Dobry wieczór"}, Marek</h1><p>${teraz.toLocaleDateString("pl-PL", { weekday: "long", day: "numeric", month: "long" })} · baza HYDMAR TEST</p></div>${przyciskDodaj()}</div>
  <div class="figs"><div class="card fig1 hero"><span>Klienci w bazie</span><b>${K.length}</b><small>aktywni</small></div><div class="card fig1"><span>Nowi w tym miesiącu</span><b>${ten}</b><small>${teraz.toLocaleDateString("pl-PL", { month: "long" })}</small></div><div class="card fig1"><span>Bez zgody RODO</span><b style="color:${bezRodo ? "var(--warn)" : "inherit"}">${bezRodo}</b><small>${bezRodo ? "do uzupełnienia" : "wszystko w porządku"}</small></div></div>
  <div class="two"><section class="card"><h2>Ostatnio dodani klienci</h2><ul class="mini">${K.slice(0, 5).map(k => wiersz(k, false)).join("") || '<li class="note">Brak klientów.</li>'}</ul><p style="margin:6px 0 10px"><a href="#klienci" style="color:var(--cu2);font-weight:600">Wszyscy klienci →</a></p></section>
  <section class="card"><h2>Budowa HYDMAR AI</h2><ul class="mini steps"><li><span class="dot ok"></span><span>Baza HYDMAR TEST, zabezpieczenia RLS</span></li><li><span class="dot ok"></span><span>Panel połączony z bazą: logowanie, MFA, klienci</span></li><li><span class="dot now"></span><span>Testy odbiorowe T1.5</span></li><li><span class="dot"></span><span>Oferty i wyceny, kalendarz, realizacje, cennik</span></li></ul></section></div>`;
}
function klienci() {
  const q = szukaj.trim().toLowerCase();
  const lista = K.filter(k => filtr === "wszyscy" || k.typ === filtr).filter(k => !q || [nazwa(k), k.telefon, k.email, k.adres, k.nip, k.notatki].join(" ").toLowerCase().includes(q)).sort((x, y) => nazwa(x).localeCompare(nazwa(y), "pl"));
  return `${pasekMfa()}<div class="head"><div><h1>Klienci</h1><p>${K.length} w bazie · ${lista.length} na liście · odświeżono ${new Date(ostatnie).toLocaleTimeString("pl-PL", { hour: "2-digit", minute: "2-digit" })}</p></div>${przyciskDodaj()}</div>
  <div class="bar"><label class="search"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/></svg><input id="szukaj" type="search" placeholder="Szukaj: nazwisko, telefon, miejscowość…" value="${esc(szukaj)}" aria-label="Szukaj klienta"></label>
  <div class="seg" role="group" aria-label="Typ klienta">${[["wszyscy", "Wszyscy"], ["osoba", "Osoby"], ["firma", "Firmy"]].map(([v, t]) => `<button data-f="${v}" aria-pressed="${filtr === v}">${t}</button>`).join("")}</div><button class="btn" data-odswiez>Odśwież</button></div>
  <div class="card list"><div class="lh"><span></span><span>Klient</span><span>Adres</span><span>Źródło</span><span>RODO</span></div>${lista.map(k => wiersz(k, true)).join("") || `<div class="empty">${q ? "Nikogo nie znaleziono dla „" + esc(szukaj) + "”." : "Brak klientów."}</div>`}</div>
  <p class="note" style="margin-top:12px">Baza HYDMAR TEST – wpisuj wyłącznie dane fikcyjne. Lista odświeża się sama co 30 s i po powrocie do karty.</p>`;
}
const OPISY = { oferty: "Oferty i wyceny: materiały, robocizna, narzut, VAT, cena końcowa, przewidywany zysk i PDF.", kalendarz: "Terminy prac i wizji lokalnych z klientem, adresem i liczbą dni.", realizacje: "Zdjęcia i opisy wykonanych prac przypisane do klientów.", cennik: "Ceny zakupu materiałów, historia zmian i dostawcy." };
function rysuj() {
  const m = $("#main"); if (!m) return;
  if (widok === "pulpit") m.innerHTML = pulpit();
  else if (widok === "klienci") m.innerHTML = klienci();
  else if (widok === "oferty") m.innerHTML = ofertaId ? kartaOferty() : listaOfert();
  else m.innerHTML = `<div class="head"><div><h1>${esc(MENU.find(x => x[0] === widok)[1])}</h1><p>Moduł w przygotowaniu</p></div></div><div class="card soon"><h2>Wkrótce</h2><p class="note" style="font-size:15px">${OPISY[widok]}</p></div>`;
  document.querySelectorAll("#nav a").forEach(a => a.dataset.v === widok ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
}
async function trasa(pobierz) {
  const h = location.hash.slice(1); widok = MENU.some(x => x[0] === h) ? h : "pulpit";
  if (pobierz) { try { await pobierzKlientow(); if (widok === "oferty") await pobierzOferty(); } catch (e) { pokaz(e.message); } }
  rysuj();
}

// ---------------------------------------------------------------- formularz i karta klienta
function otworz(t, body, stopka) { $("#sh-t").textContent = t; $("#sh-b").innerHTML = body; $("#sh-f").innerHTML = stopka; $("#sheet").classList.add("on"); }
function zamknij() { $("#sheet").classList.remove("on"); }
function formularz(k) {
  k = k || { typ: "osoba", zgoda_rodo: false };
  const pole = (id, et, typ = "text", extra = "") => `<label>${et}<input id="k-${id}" type="${typ}" value="${esc(k[id] || "")}" ${extra}></label>`;
  otworz(k.id ? "Edytuj klienta" : "Nowy klient", `<form class="fl" id="form" novalidate>
   <label>Typ klienta<select id="k-typ" ${k.id ? "disabled" : ""}><option value="osoba" ${k.typ === "osoba" ? "selected" : ""}>Osoba prywatna</option><option value="firma" ${k.typ === "firma" ? "selected" : ""}>Firma</option></select></label>
   <div id="p-osoba">${pole("imie_nazwisko", "Imię i nazwisko *", "text", 'autocomplete="off"')}</div>
   <div id="p-firma" class="g2">${pole("firma", "Nazwa firmy *")}${pole("nip", "NIP", "text", 'inputmode="numeric"')}</div>
   <div class="g2">${pole("telefon", "Telefon", "tel", 'inputmode="tel"')}${pole("email", "E-mail", "email")}</div>
   ${pole("adres", "Adres lub miejscowość")}
   <label>Skąd klient<select id="k-zrodlo">${["", "polecenie", "telefon", "strona www", "Google", "Facebook", "inne"].map(z => `<option value="${z}" ${k.zrodlo === z ? "selected" : ""}>${z || "— wybierz —"}</option>`).join("")}</select></label>
   <label>Notatki<textarea id="k-notatki">${esc(k.notatki || "")}</textarea></label>
   <label class="chk"><input id="k-zgoda_rodo" type="checkbox" ${k.zgoda_rodo ? "checked" : ""}><span>Klient zgodził się na przetwarzanie danych (RODO)</span></label>
   <p class="err" id="blad" hidden></p></form>`,
   `${k.id ? `<button class="btn" id="usun" style="margin-right:auto;color:var(--warn)">Ukryj</button>` : ""}<button class="btn" data-close>Anuluj</button><button class="btn p" id="zapisz">${k.id ? "Zapisz zmiany" : "Dodaj klienta"}</button>`);
  const typ = () => { const f = $("#k-typ").value === "firma"; $("#p-osoba").hidden = f; $("#p-firma").hidden = !f; };
  typ(); $("#k-typ").onchange = typ;
  $("#zapisz").onclick = () => zapiszForm(k);
  $("#form").onsubmit = e => { e.preventDefault(); zapiszForm(k); };
  if (k.id) $("#usun").onclick = () => ukryj(k);
}
async function zapiszForm(k) {
  const v = n => $("#k-" + n).value.trim();
  const r = { typ: v("typ"), imie_nazwisko: v("imie_nazwisko"), firma: v("firma"), nip: v("nip").replace(/\D/g, ""), telefon: v("telefon"), email: v("email"), adres: v("adres"), zrodlo: v("zrodlo"), notatki: v("notatki"), zgoda_rodo: $("#k-zgoda_rodo").checked };
  const bledy = []; document.querySelectorAll("#form .inv").forEach(e => e.classList.remove("inv"));
  const zle = (p, t) => { bledy.push(t); $("#k-" + p).classList.add("inv"); };
  if (r.typ === "osoba" && r.imie_nazwisko.length < 3) zle("imie_nazwisko", "Podaj imię i nazwisko.");
  if (r.typ === "firma" && r.firma.length < 2) zle("firma", "Podaj nazwę firmy.");
  if (r.typ === "firma" && r.nip && r.nip.length !== 10) zle("nip", "NIP ma 10 cyfr.");
  if (r.telefon && r.telefon.replace(/\D/g, "").length < 9) zle("telefon", "Telefon ma co najmniej 9 cyfr.");
  if (r.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(r.email)) zle("email", "Sprawdź adres e-mail.");
  if (!r.telefon && !r.email) zle("telefon", "Podaj telefon albo e-mail.");
  const b = $("#blad");
  if (bledy.length) { b.textContent = bledy.join(" "); b.hidden = false; return; }
  for (const p of Object.keys(r)) if (r[p] === "") r[p] = null;
  if (r.typ === "osoba") { r.firma = null; r.nip = null; } else r.imie_nazwisko = null;
  const przycisk = $("#zapisz"); przycisk.disabled = true; przycisk.textContent = "Zapisywanie…";
  try {
    if (k.id) { const { typ, ...zm } = r; await zmienKlienta(k.id, zm); }
    else await zapytanie("/rest/v1/klienci", { metoda: "POST", body: r, naglowki: { Prefer: "return=minimal" } });
    await pobierzKlientow(); zamknij();
    pokaz(k.id ? "Zapisano zmiany w bazie." : `Dodano do bazy: ${nazwa(r)}`);
    if (!k.id && widok !== "klienci") location.hash = "klienci"; else rysuj();
  } catch (e) { b.textContent = e.message; b.hidden = false; przycisk.disabled = false; przycisk.textContent = k.id ? "Zapisz zmiany" : "Dodaj klienta"; }
}
// PATCH zwraca zmienione wiersze: RLS bez uprawnien NIE zwraca bledu, tylko pomija wiersz - wtedy 0 wierszy = brak zapisu
async function zmienKlienta(id, zm) {
  const w = await zapytanie(`/rest/v1/klienci?id=eq.${encodeURIComponent(id)}&select=id`, { metoda: "PATCH", body: zm, naglowki: { Prefer: "return=representation" } });
  if (!Array.isArray(w) || w.length !== 1) throw new Error("Baza nie zapisała zmiany (brak uprawnień). Do zapisu potrzebny jest kod MFA.");
}
async function ustawAktywny(k, a) { await zmienKlienta(k.id, { aktywny: a }); await pobierzKlientow(); rysuj(); }
async function ukryj(k) {
  try { await ustawAktywny(k, false); zamknij(); pokaz(`Ukryto: ${nazwa(k)}`, () => ustawAktywny(k, true)); }
  catch (e) { const b = $("#blad"); if (b) { b.textContent = e.message; b.hidden = false; } }
}
function szczegoly(id) {
  const k = K.find(x => String(x.id) === String(id)); if (!k) return;
  const p = (et, w) => w ? `<dt>${et}</dt><dd>${esc(w)}</dd>` : "";
  otworz(nazwa(k), `<dl class="dl">${p("Typ", k.typ === "firma" ? "Firma" : "Osoba prywatna")}${p("NIP", k.nip)}${p("Telefon", k.telefon)}${p("E-mail", k.email)}${p("Adres", k.adres)}${p("Źródło", k.zrodlo)}${p("RODO", k.zgoda_rodo ? "zgoda udzielona" : "brak zgody")}${p("Dodany", data(k.created_at))}${p("Zmieniony", k.updated_at && data(k.updated_at))}${p("Notatki", k.notatki)}</dl>`,
   `<button class="btn" data-close>Zamknij</button><button class="btn p" id="edytuj" ${aal2() ? "" : "disabled title=\"Wymaga kodu MFA\""}>Edytuj</button>`);
  $("#edytuj").onclick = () => formularz(k);
}
let tt;
function pokaz(t, fn) { cofnij = fn || null; $("#toast-t").textContent = t; $("#toast-u").hidden = !fn; $("#toast").classList.add("on"); clearTimeout(tt); tt = setTimeout(() => $("#toast").classList.remove("on"), 6000); }
$("#toast-u").onclick = async () => { const f = cofnij; cofnij = null; $("#toast").classList.remove("on"); if (f) { try { await f(); } catch (e) { pokaz(e.message); } } };

document.addEventListener("click", e => {
  if (e.target.closest("[data-close]")) return zamknij();
  if (e.target.closest("[data-mfa]")) return ekranMfa();
  if (e.target.closest("[data-odswiez]")) return trasa(true);
  const d = e.target.closest("[data-dodaj]"); if (d && !d.disabled) return formularz();
  const r = e.target.closest(".row[data-id]"); if (r) return szczegoly(r.dataset.id);
  const f = e.target.closest("[data-f]"); if (f) { filtr = f.dataset.f; rysuj(); }
});
document.addEventListener("input", e => { if (e.target.id === "szukaj") { szukaj = e.target.value; const p = e.target.selectionStart; rysuj(); const s = $("#szukaj"); s.focus(); s.setSelectionRange(p, p); } });
document.addEventListener("keydown", e => { if (e.key === "Escape") zamknij(); });
window.addEventListener("hashchange", () => { ofertaId = null; trasa(true); });
const odswiezJesliWidoczny = () => { if (S && $("#main") && document.visibilityState === "visible" && !$("#sheet").classList.contains("on") && !ofertaId) trasa(true); };
document.addEventListener("visibilitychange", odswiezJesliWidoczny);
setInterval(odswiezJesliWidoczny, 30000);


// ================================================================ MODUL OFERT
// Wszystkie ceny, VAT, wartosci i sumy liczy baza: przelicz_oferte() (koszt zakupu + regula cenowa, reguly VAT
// zalezne od typu budynku i metrazu). Panel zapisuje tylko to, na co pozwalaja uprawnienia kolumn i RLS
// (oferty i pozycje tylko w statusie 'szkic', zapis tylko z MFA). Usuwania pozycji baza nie dopuszcza.
let O = [], ofertaId = null, OBI = [], POZ = [], PROD = null, USL = null;
const STATUS = { szkic: "Szkic", do_zatwierdzenia: "Do zatwierdzenia", zatwierdzona: "Zatwierdzona", wyslana: "Wysłana", zaakceptowana: "Zaakceptowana", odrzucona: "Odrzucona", wygasla: "Wygasła" };
const TYP_BUD = { dom_jednorodzinny: "Dom jednorodzinny", lokal_mieszkalny: "Lokal mieszkalny", budynek_mieszany: "Budynek mieszany", lokal_uzytkowy: "Lokal użytkowy", inny: "Inny" };
const RODZ = { material: "Materiał", urzadzenie: "Urządzenie", robocizna: "Robocizna", robocizna_ryczalt: "Ryczałt", urzadzenie_klienta: "Urządzenie klienta", inne: "Inne" };
const VAT_PROC = { "23": 23, "8": 8, "5": 5, "0": 0, zw: 0 };
const zl = v => v == null || v === "" ? "–" : Number(v).toLocaleString("pl-PL", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " zł";
const liczba = v => Number(v).toLocaleString("pl-PL", { maximumFractionDigits: 3 });
const nazwaKlienta = id => { const k = K.find(x => String(x.id) === String(id)); return k ? nazwa(k) : "klient nr " + id; };
const ofertaAkt = () => O.find(o => String(o.id) === String(ofertaId));
const edytowalna = () => aal2() && (ofertaAkt() || {}).status === "szkic";

async function pobierzOferty() {
  O = (await zapytanie("/rest/v1/oferty?select=id,numer,klient_id,obiekt_id,typ_oferty,tytul,status,data_oferty,wazna_do,warunki,suma_netto,suma_vat,suma_brutto,ma_blokady,robocze,created_at") || [])
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  if (ofertaId) await pobierzSzczegoly();
}
async function pobierzSlowniki() {
  if (!PROD) PROD = (await zapytanie("/rest/v1/produkty?select=id,nazwa,rodzaj,jm_bazowa,czy_do_ofert,aktywny") || []).filter(p => p.aktywny && p.czy_do_ofert).sort((a, b) => a.nazwa.localeCompare(b.nazwa, "pl"));
  if (!USL) USL = (await zapytanie("/rest/v1/uslugi?select=id,nazwa,jm,cena_netto,norma_rbh,kategoria,aktywny") || []).filter(u => u.aktywny).sort((a, b) => a.nazwa.localeCompare(b.nazwa, "pl"));
}
async function pobierzSzczegoly() {
  const of = ofertaAkt(); if (!of) return;
  POZ = (await zapytanie(`/rest/v1/oferty_pozycje?select=*&oferta_id=eq.${encodeURIComponent(of.id)}`) || []).sort((a, b) => a.lp - b.lp);
  OBI = await zapytanie(`/rest/v1/obiekty?select=*&klient_id=eq.${encodeURIComponent(of.klient_id)}`) || [];
}
async function otworzOferte(id) { ofertaId = id; try { await pobierzSlowniki(); await pobierzSzczegoly(); } catch (e) { pokaz(e.message); } rysuj(); window.scrollTo(0, 0); }

const przyciskNowaOferta = () => `<button class="btn p" data-nowa-oferta ${aal2() ? "" : "disabled title=\"Wymaga kodu MFA\""}><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 5v14M5 12h14"/></svg>Nowa oferta</button>`;
function listaOfert() {
  return `${pasekMfa()}<div class="head"><div><h1>Oferty</h1><p>${O.length} ofert · ceny liczy baza HYDMAR (koszt zakupu + narzut, VAT według reguł)</p></div>${przyciskNowaOferta()}</div>
  <div class="card list"><div class="lh lh-of"><span>Numer</span><span>Klient i tytuł</span><span>Status</span><span>Brutto</span></div>
  ${O.map(o => `<button class="row row-of" data-oferta="${esc(o.id)}"><span class="c nr">${esc(o.numer)}</span><span class="who"><b>${esc(nazwaKlienta(o.klient_id))}</b><small>${esc(o.tytul)} · ${esc(o.data_oferty)}</small></span><span class="tag ${o.ma_blokady ? "n" : ""}">${esc(STATUS[o.status] || o.status)}${o.ma_blokady && o.status === "szkic" ? " · do uzupełnienia" : ""}</span><span class="kw">${zl(o.suma_brutto)}</span></button>`).join("") || `<div class="empty">Brak ofert. Utwórz pierwszą.</div>`}</div>
  <p class="note" style="margin-top:12px">Baza HYDMAR TEST – dane fikcyjne. Pozycji nie da się usuwać (zasada bazy); błędną pozycję popraw albo ustaw jej ilość.</p>`;
}

function podsumowanie() {
  const ok = POZ.filter(p => p.status_pozycji === "ok");
  let koszt = 0, kosztNieznany = 0, netto = 0;
  for (const p of ok) {
    netto += Number(p.wartosc_netto || 0);
    if (p.koszt_netto_jm == null) kosztNieznany++; else koszt += Number(p.koszt_netto_jm) * Number(p.ilosc);
  }
  const zysk = netto - koszt, marza = netto > 0 ? 100 * zysk / netto : 0;
  return { netto, koszt, zysk, marza, kosztNieznany, blokady: POZ.filter(p => p.status_pozycji && p.status_pozycji !== "ok"), nieprzeliczone: POZ.filter(p => !p.status_pozycji) };
}
function kartaOferty() {
  const of = ofertaAkt(); if (!of) return `<div class="empty">Nie znaleziono oferty.</div>`;
  const ob = OBI.find(o => String(o.id) === String(of.obiekt_id)) || {};
  const sp = podsumowanie(), ed = edytowalna();
  const sekcje = [...new Set(POZ.map(p => p.sekcja))];
  const wiersz = p => `<button class="row row-poz" data-poz="${esc(p.id)}" ${ed ? "" : "data-tylko-podglad"}><span class="c nr">${esc(p.lp)}</span>
    <span class="who"><b>${esc(p.nazwa_dla_klienta)}</b><small>${esc(RODZ[p.rodzaj] || p.rodzaj)} · ${liczba(p.ilosc)} ${esc(p.jm)} × ${zl(p.cena_netto_jm)} netto · VAT ${p.stawka_vat ? esc(p.stawka_vat) + "%" : "?"}${p.koszt_netto_jm != null ? " · koszt " + zl(Number(p.koszt_netto_jm) * Number(p.ilosc)) : ""}</small>
    ${(p.ostrzezenia || []).length ? `<small class="ostrz">${p.ostrzezenia.map(esc).join(" ")}</small>` : ""}</span>
    <span class="tag ${p.status_pozycji === "ok" ? "" : "n"}">${p.status_pozycji === "ok" ? "OK" : esc((p.status_pozycji || "do przeliczenia").replace(/_/g, " "))}</span><span class="kw">${zl(p.wartosc_netto)}</span></button>`;
  return `${pasekMfa()}<p style="margin:0 0 10px"><a href="#oferty" data-wroc style="color:var(--cu2);font-weight:600">← Wszystkie oferty</a></p>
  <div class="head"><div><h1>${esc(of.tytul)}</h1><p>${esc(of.numer)} · ${esc(nazwaKlienta(of.klient_id))} · ${esc(STATUS[of.status] || of.status)} · ważna do ${esc(of.wazna_do)}</p></div>
  <div class="akcje">${ed ? `<button class="btn" data-przelicz>Przelicz</button><button class="btn p" data-poz-dodaj><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 5v14M5 12h14"/></svg>Dodaj pozycję</button>` : ""}<button class="btn" data-drukuj>PDF / drukuj</button></div></div>
  <div class="figs"><div class="card fig1 hero"><span>Cena dla klienta (brutto)</span><b>${zl(of.suma_brutto)}</b><small>netto ${zl(of.suma_netto)} · VAT ${zl(of.suma_vat)}</small></div>
   <div class="card fig1"><span>Przewidywany zysk</span><b style="color:${sp.zysk < 0 ? "var(--warn)" : "inherit"}">${zl(sp.zysk)}</b><small>marża ${sp.marza.toFixed(1)}% · koszt ${zl(sp.koszt)}${sp.kosztNieznany ? ` · ${sp.kosztNieznany} poz. bez kosztu` : ""}</small></div>
   <div class="card fig1"><span>Obiekt</span><b style="font-size:20px">${esc(TYP_BUD[ob.typ_budynku] || "–")}</b><small>${[ob.adres, ob.powierzchnia_m2 ? ob.powierzchnia_m2 + " m²" : "", of.typ_oferty === "montaz" ? "montaż" : "sprzedaż materiału"].filter(Boolean).map(esc).join(" · ")}</small></div></div>
  ${sp.blokady.length || sp.nieprzeliczone.length ? `<div class="pasek"><span><b>Do uzupełnienia przed wysłaniem:</b> ${sp.blokady.length} poz. wymaga decyzji${sp.nieprzeliczone.length ? `, ${sp.nieprzeliczone.length} nieprzeliczonych – kliknij Przelicz` : ""}. Pozycje z problemem nie wchodzą do sumy.</span></div>` : ""}
  ${sekcje.map(sek => `<h2 class="sek">${esc(sek)}</h2><div class="card list">${POZ.filter(p => p.sekcja === sek).map(wiersz).join("")}</div>`).join("") || `<div class="card empty">Brak pozycji. ${ed ? "Dodaj pierwszą pozycję." : ""}</div>`}
  <p class="note" style="margin-top:12px">Ceny netto i koszty widzisz tylko Ty. Wydruk dla klienta pokazuje ceny brutto. ${ed ? "Kliknij pozycję, aby ją poprawić." : "Oferta tylko do odczytu (status inny niż szkic albo brak kodu MFA)."}</p>`;
}

function formularzOferty() {
  const kl = [...K].sort((a, b) => nazwa(a).localeCompare(nazwa(b), "pl"));
  const za14 = new Date(Date.now() + 14 * 864e5); const d = za14.getFullYear() + "-" + String(za14.getMonth() + 1).padStart(2, "0") + "-" + String(za14.getDate()).padStart(2, "0");
  otworz("Nowa oferta", `<form class="fl" id="form-of" novalidate>
   <label>Klient *<select id="o-klient"><option value="">— wybierz —</option>${kl.map(k => `<option value="${esc(k.id)}">${esc(nazwa(k))}${k.adres ? " · " + esc(k.adres) : ""}</option>`).join("")}</select></label>
   <label>Tytuł oferty *<input id="o-tytul" placeholder="np. Wymiana kotła i kotłownia"></label>
   <div class="g2"><label>Rodzaj<select id="o-typ"><option value="montaz">Montaż (usługa z materiałem)</option><option value="sprzedaz_materialu">Sprzedaż materiału</option></select></label>
   <label>Ważna do<input id="o-wazna" type="date" value="${d}"></label></div>
   <fieldset class="fs"><legend>Obiekt (potrzebny do VAT)</legend>
   <label>Adres obiektu<input id="o-adres" placeholder="ulica, miejscowość"></label>
   <div class="g2"><label>Typ budynku *<select id="o-bud">${Object.entries(TYP_BUD).map(([v, t]) => `<option value="${v}">${t}</option>`).join("")}</select></label>
   <label>Powierzchnia (m²)<input id="o-m2" type="number" inputmode="decimal" min="1" step="0.1"></label></div></fieldset>
   <p class="err" id="blad" hidden></p></form>`,
   `<button class="btn" data-close>Anuluj</button><button class="btn p" id="o-zapisz">Utwórz ofertę</button>`);
  $("#o-klient").onchange = () => { const k = K.find(x => String(x.id) === $("#o-klient").value); if (k && !$("#o-adres").value) $("#o-adres").value = k.adres || ""; };
  $("#o-zapisz").onclick = zapiszOferte;
}
async function zapiszOferte() {
  const b = $("#blad"), v = id => $("#" + id).value.trim();
  const klient = v("o-klient"), tytul = v("o-tytul"), m2 = v("o-m2");
  const bledy = []; if (!klient) bledy.push("Wybierz klienta."); if (tytul.length < 3) bledy.push("Podaj tytuł.");
  if (m2 && !(Number(m2) > 0)) bledy.push("Powierzchnia musi być dodatnia.");
  if (bledy.length) { b.textContent = bledy.join(" "); b.hidden = false; return; }
  const p = $("#o-zapisz"); p.disabled = true; p.textContent = "Tworzenie…";
  try {
    await zapytanie("/rest/v1/obiekty", { metoda: "POST", body: { klient_id: Number(klient), adres: v("o-adres") || null, typ_budynku: v("o-bud"), powierzchnia_m2: m2 ? Number(m2) : null }, naglowki: { Prefer: "return=minimal" } });
    const obiekty = await zapytanie(`/rest/v1/obiekty?select=id&klient_id=eq.${encodeURIComponent(klient)}`) || [];
    const obiekt = Math.max(...obiekty.map(o => Number(o.id)));
    const t = new Date(), pref = `HT/${t.getFullYear()}/${String(t.getMonth() + 1).padStart(2, "0")}/`;
    await pobierzOferty();
    let nr = O.filter(o => String(o.numer).startsWith(pref)).length + 1, numer;
    for (let proba = 0; proba < 5; proba++, nr++) {
      numer = pref + String(nr).padStart(3, "0");
      try { await zapytanie("/rest/v1/oferty", { metoda: "POST", body: { numer, klient_id: Number(klient), obiekt_id: obiekt, typ_oferty: v("o-typ"), tytul, wazna_do: v("o-wazna") || null }, naglowki: { Prefer: "return=minimal" } }); break; }
      catch (e) { if (e.status !== 409 || proba === 4) throw e; }
    }
    await pobierzOferty();
    const nowa = O.find(o => o.numer === numer);
    zamknij(); pokaz(`Utworzono ofertę ${numer}`);
    if (nowa) await otworzOferte(nowa.id); else rysuj();
  } catch (e) { b.textContent = e.message; b.hidden = false; p.disabled = false; p.textContent = "Utwórz ofertę"; }
}

function formularzPozycji(poz) {
  const nowa = !poz; poz = poz || { rodzaj: "material", ilosc: 1, sekcja: [...new Set(POZ.map(p => p.sekcja))].pop() || "Materiały" };
  const sekcje = [...new Set(["Kotłownia", "Instalacja", "Materiały", "Robocizna", ...POZ.map(p => p.sekcja)])];
  otworz(nowa ? "Nowa pozycja" : "Pozycja " + poz.lp, `<form class="fl" id="form-poz" novalidate>
   <label>Rodzaj<select id="p-rodzaj" ${nowa ? "" : "disabled"}>${["material", "urzadzenie", "robocizna", "robocizna_ryczalt", "urzadzenie_klienta"].map(r => `<option value="${r}" ${poz.rodzaj === r ? "selected" : ""}>${RODZ[r]}</option>`).join("")}</select></label>
   <div id="p-prod-w"><label>Produkt z kartoteki *<input id="p-szukaj" placeholder="Szukaj: kocioł, zawór, miedź…" autocomplete="off"></label>
     <select id="p-prod" size="6" class="lista-wyb"></select></div>
   <div id="p-usl-w"><label>Usługa z cennika *<select id="p-usl">${(USL || []).map(u => `<option value="${esc(u.id)}" ${String(poz.usluga_id) === String(u.id) ? "selected" : ""}>${esc(u.nazwa)} – ${zl(u.cena_netto)}/${esc(u.jm)} netto</option>`).join("")}</select></label></div>
   <div id="p-naz-w"><label>Nazwa dla klienta *<input id="p-nazwa" value="${esc(poz.nazwa_dla_klienta || "")}"></label></div>
   <div class="g2"><label>Ilość *<input id="p-ilosc" type="number" inputmode="decimal" min="0.001" step="any" value="${esc(poz.ilosc)}"></label>
     <label>Jednostka<input id="p-jm" value="${esc(poz.jm || "")}" readonly></label></div>
   <div id="p-rycz-w" class="g2"><label>Kwota ryczałtu netto *<input id="p-cena" type="number" inputmode="decimal" min="0" step="0.01" value="${esc(poz.cena_reczna_netto ?? "")}"></label>
     <label>Szacowane roboczogodziny<input id="p-rbh" type="number" inputmode="decimal" min="0" step="0.5" value="${esc(poz.plan_rbh ?? "")}"></label></div>
   <div id="p-reczna-w"><label>Cena ręczna netto (opcjonalnie, zamiast narzutu)<input id="p-reczna" type="number" inputmode="decimal" min="0" step="0.01" value="${poz.rodzaj !== "robocizna_ryczalt" ? esc(poz.cena_reczna_netto ?? "") : ""}"></label></div>
   <label>Sekcja oferty<input id="p-sekcja" list="p-sekcje" value="${esc(poz.sekcja)}"><datalist id="p-sekcje">${sekcje.map(x => `<option value="${esc(x)}">`).join("")}</datalist></label>
   <p class="err" id="blad" hidden></p></form>`,
   `<button class="btn" data-close>Anuluj</button><button class="btn p" id="p-zapisz">${nowa ? "Dodaj i przelicz" : "Zapisz i przelicz"}</button>`);
  const rysujProd = () => { const q = $("#p-szukaj").value.trim().toLowerCase(), r = $("#p-rodzaj").value;
    $("#p-prod").innerHTML = (PROD || []).filter(p => (r === "urzadzenie" ? p.rodzaj === "urzadzenie" : p.rodzaj !== "urzadzenie") && (!q || p.nazwa.toLowerCase().includes(q)))
      .slice(0, 60).map(p => `<option value="${esc(p.id)}" ${String(poz.produkt_id) === String(p.id) ? "selected" : ""}>${esc(p.nazwa)} (${esc(p.jm_bazowa)})</option>`).join(""); };
  const ustawJm = () => { const r = $("#p-rodzaj").value;
    if (r === "material" || r === "urzadzenie") { const p = (PROD || []).find(x => String(x.id) === $("#p-prod").value); if (p) { $("#p-jm").value = p.jm_bazowa; if (nowa || !$("#p-nazwa").value) $("#p-nazwa").value = p.nazwa.replace(/\s*\(FIKCYJN[AYE]\)/i, ""); } }
    else if (r === "robocizna") { const u = (USL || []).find(x => String(x.id) === $("#p-usl").value); if (u) { $("#p-jm").value = u.jm; if (nowa || !$("#p-nazwa").value) $("#p-nazwa").value = u.nazwa; } }
    else { $("#p-jm").value = r === "robocizna_ryczalt" ? "ryczalt" : "szt";
      if (!$("#p-nazwa").value) $("#p-nazwa").value = r === "robocizna_ryczalt" ? "Robocizna – ryczałt" : "Urządzenie klienta (montaż)"; } };
  const tryb = () => { const r = $("#p-rodzaj").value, mat = r === "material" || r === "urzadzenie";
    $("#p-prod-w").hidden = !mat; $("#p-usl-w").hidden = r !== "robocizna"; $("#p-rycz-w").hidden = r !== "robocizna_ryczalt"; $("#p-reczna-w").hidden = !mat;
    if (mat) rysujProd(); ustawJm(); };
  $("#p-rodzaj").onchange = tryb; $("#p-szukaj").oninput = rysujProd; $("#p-prod").onchange = ustawJm; $("#p-usl").onchange = ustawJm;
  tryb();
  $("#p-zapisz").onclick = () => zapiszPozycje(poz, nowa);
}
async function zapiszPozycje(poz, nowa) {
  const b = $("#blad"), v = id => $("#" + id).value.trim(), r = $("#p-rodzaj").value, bledy = [];
  const w = { sekcja: v("p-sekcja") || "Pozycje", rodzaj: r, nazwa_dla_klienta: v("p-nazwa"), ilosc: Number(v("p-ilosc")), jm: v("p-jm"),
              produkt_id: null, usluga_id: null, cena_reczna_netto: null, plan_rbh: null };
  if (r === "material" || r === "urzadzenie") { w.produkt_id = Number(v("p-prod")) || null; if (!w.produkt_id) bledy.push("Wybierz produkt z listy."); if (v("p-reczna")) w.cena_reczna_netto = Number(v("p-reczna")); }
  if (r === "robocizna") { w.usluga_id = Number(v("p-usl")) || null; if (!w.usluga_id) bledy.push("Wybierz usługę."); }
  if (r === "robocizna_ryczalt") { if (!(Number(v("p-cena")) > 0)) bledy.push("Podaj kwotę ryczałtu."); w.cena_reczna_netto = Number(v("p-cena")) || null; w.plan_rbh = v("p-rbh") ? Number(v("p-rbh")) : null; }
  if (!(w.ilosc > 0)) bledy.push("Ilość musi być większa od zera.");
  if (w.nazwa_dla_klienta.length < 2) bledy.push("Podaj nazwę dla klienta.");
  if (!w.jm) bledy.push("Brak jednostki.");
  if (bledy.length) { b.textContent = bledy.join(" "); b.hidden = false; return; }
  const p = $("#p-zapisz"); p.disabled = true; p.textContent = "Zapisywanie…";
  try {
    if (nowa) await zapytanie("/rest/v1/oferty_pozycje", { metoda: "POST", body: { oferta_id: ofertaId, lp: Math.max(0, ...POZ.map(x => x.lp)) + 1, ...w }, naglowki: { Prefer: "return=minimal" } });
    else { const { rodzaj, ...zm } = w; const z = await zapytanie(`/rest/v1/oferty_pozycje?id=eq.${encodeURIComponent(poz.id)}&select=id`, { metoda: "PATCH", body: zm, naglowki: { Prefer: "return=representation" } });
      if (!Array.isArray(z) || z.length !== 1) throw new Error("Baza nie zapisała zmiany (oferta nie jest szkicem albo brak kodu MFA)."); }
    await przelicz(); zamknij(); pokaz(nowa ? "Dodano pozycję i przeliczono ofertę." : "Zapisano i przeliczono.");
  } catch (e) { b.textContent = e.message; b.hidden = false; p.disabled = false; p.textContent = nowa ? "Dodaj i przelicz" : "Zapisz i przelicz"; }
}
async function przelicz() {
  await zapytanie("/rest/v1/rpc/przelicz_oferte", { metoda: "POST", body: { p_oferta_id: Number(ofertaId) } });
  await pobierzOferty(); rysuj();
}
function oknoVat(poz) {
  otworz("Decyzja VAT – poz. " + poz.lp, `<form class="fl" novalidate><p class="info" style="margin:0">${esc(poz.vat_uzasadnienie || "Reguła VAT wymaga Twojej decyzji.")}</p>
   <label>Stawka VAT<select id="v-st"><option value="8">8%</option><option value="23">23%</option></select></label>
   <label>Uzasadnienie *<input id="v-uz" placeholder="np. dom 120 m², montaż w budynku mieszkalnym"></label><p class="err" id="blad" hidden></p></form>`,
   `<button class="btn" data-close>Anuluj</button><button class="btn p" id="v-ok">Zatwierdź stawkę</button>`);
  $("#v-ok").onclick = async () => { const uz = $("#v-uz").value.trim(), b = $("#blad");
    if (uz.length < 5) { b.textContent = "Podaj uzasadnienie."; b.hidden = false; return; }
    try { await zapytanie("/rest/v1/rpc/decyzja_vat", { metoda: "POST", body: { p_pozycja_id: Number(poz.id), p_stawka: $("#v-st").value, p_uzasadnienie: uz } }); await przelicz(); zamknij(); pokaz("Zapisano decyzję VAT."); }
    catch (e) { b.textContent = e.message; b.hidden = false; } };
}
function kliknietaPozycja(id) {
  const p = POZ.find(x => String(x.id) === String(id)); if (!p) return;
  if (!edytowalna()) return pokaz(aal2() ? "Oferta nie jest szkicem – zmiany wymagają nowej wersji." : "Do edycji potrzebny jest kod MFA.");
  if (p.status_pozycji === "vat_do_decyzji") return oknoVat(p);
  formularzPozycji(p);
}

// ---------------------------------------------------------------- wydruk dla klienta (ceny brutto)
function drukuj() {
  const of = ofertaAkt(), ob = OBI.find(o => String(o.id) === String(of.obiekt_id)) || {}, k = K.find(x => String(x.id) === String(of.klient_id)) || {};
  const brutto = p => Number(p.wartosc_netto || 0) * (1 + (VAT_PROC[p.stawka_vat] || 0) / 100);
  const widoczne = POZ.filter(p => p.widoczna !== false && p.status_pozycji === "ok");
  const sekcje = [...new Set(widoczne.map(p => p.sekcja))];
  const blok = of.ma_blokady || POZ.some(p => p.status_pozycji !== "ok");
  let w = $("#wydruk"); if (!w) { w = document.createElement("div"); w.id = "wydruk"; document.body.appendChild(w); }
  w.innerHTML = `<div class="w-glowa"><div><b class="w-firma">HYDMAR</b><div>Instalacje wodne, grzewcze i ogrzewanie podłogowe</div></div>
   <div class="w-nr"><b>Oferta ${esc(of.numer)}</b><div>z dnia ${esc(of.data_oferty)} · ważna do ${esc(of.wazna_do)}</div></div></div>
   <div class="w-test">WERSJA TESTOWA – DANE FIKCYJNE${blok ? " · OFERTA ROBOCZA: NIE WSZYSTKIE POZYCJE SĄ WYCENIONE" : ""}</div>
   <div class="w-dla"><div><small>Dla</small><b>${esc(nazwaKlienta(of.klient_id))}</b><div>${esc(k.adres || "")}</div></div><div><small>Obiekt</small><b>${esc(ob.adres || "–")}</b><div>${esc(TYP_BUD[ob.typ_budynku] || "")}${ob.powierzchnia_m2 ? ", " + esc(ob.powierzchnia_m2) + " m²" : ""}</div></div></div>
   <h1 class="w-tyt">${esc(of.tytul)}</h1>
   <table class="w-tab"><thead><tr><th>Zakres</th><th class="num">Ilość</th><th class="num">Wartość brutto</th></tr></thead><tbody>
   ${sekcje.map(s => `<tr class="w-sek"><td colspan="2">${esc(s)}</td><td class="num">${zl(widoczne.filter(p => p.sekcja === s).reduce((a, p) => a + brutto(p), 0))}</td></tr>
     ${widoczne.filter(p => p.sekcja === s).map(p => `<tr><td>${esc(p.nazwa_dla_klienta)}</td><td class="num">${liczba(p.ilosc)} ${esc(p.jm)}</td><td class="num">${zl(brutto(p))}</td></tr>`).join("")}`).join("")}
   </tbody><tfoot><tr><td colspan="2">Razem do zapłaty (brutto)</td><td class="num">${zl(of.suma_brutto)}</td></tr></tfoot></table>
   <p class="w-vat">Ceny zawierają podatek VAT${[...new Set(widoczne.map(p => p.stawka_vat))].length ? " (" + [...new Set(widoczne.map(p => p.stawka_vat + "%"))].join(", ") + ")" : ""}.</p>
   ${of.warunki ? `<p class="w-war">${esc(of.warunki)}</p>` : ""}
   <p class="w-stopka">Hydmar · oferta przygotowana w systemie HYDMAR AI</p>`;
  window.print();
}

document.addEventListener("click", e => {
  if (e.target.closest("[data-wroc]")) { e.preventDefault(); ofertaId = null; return trasa(true); }
  if (e.target.closest("[data-nowa-oferta]") && !e.target.closest("[data-nowa-oferta]").disabled) return formularzOferty();
  const o = e.target.closest("[data-oferta]"); if (o) return otworzOferte(o.dataset.oferta);
  if (e.target.closest("[data-poz-dodaj]")) return pobierzSlowniki().then(() => formularzPozycji()).catch(er => pokaz(er.message));
  const p = e.target.closest("[data-poz]"); if (p) return kliknietaPozycja(p.dataset.poz);
  if (e.target.closest("[data-przelicz]")) return przelicz().then(() => pokaz("Przeliczono w bazie.")).catch(er => pokaz(er.message));
  if (e.target.closest("[data-drukuj]")) return drukuj();
});

function start() {
  const b = bladKonfiguracji();
  if (b) { $("#ekran").innerHTML = `<div class="wejscie"><div class="card"><h1>Panel zatrzymany</h1><p class="err">${esc(b)}</p></div></div>`; return; }
  if (S) poZalogowaniu(); else ekranLogowania();
}
start();
}
