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
const MENU = [["pulpit", "Pulpit"], ["klienci", "Klienci"], ["oferty", "Oferty", 1], ["kalendarz", "Kalendarz", 1], ["realizacje", "Realizacje", 1], ["cennik", "Cennik", 1]];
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
  else m.innerHTML = `<div class="head"><div><h1>${esc(MENU.find(x => x[0] === widok)[1])}</h1><p>Moduł w przygotowaniu</p></div></div><div class="card soon"><h2>Wkrótce</h2><p class="note" style="font-size:15px">${OPISY[widok]}</p></div>`;
  document.querySelectorAll("#nav a").forEach(a => a.dataset.v === widok ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
}
async function trasa(pobierz) {
  const h = location.hash.slice(1); widok = MENU.some(x => x[0] === h) ? h : "pulpit";
  if (pobierz) { try { await pobierzKlientow(); } catch (e) { pokaz(e.message); } }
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
window.addEventListener("hashchange", () => trasa(false));
const odswiezJesliWidoczny = () => { if (S && $("#main") && document.visibilityState === "visible" && !$("#sheet").classList.contains("on")) trasa(true); };
document.addEventListener("visibilitychange", odswiezJesliWidoczny);
setInterval(odswiezJesliWidoczny, 30000);

function start() {
  const b = bladKonfiguracji();
  if (b) { $("#ekran").innerHTML = `<div class="wejscie"><div class="card"><h1>Panel zatrzymany</h1><p class="err">${esc(b)}</p></div></div>`; return; }
  if (S) poZalogowaniu(); else ekranLogowania();
}
start();
}
