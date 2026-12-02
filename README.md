# Planificare personal – 4 lucrători

Versiune cu interfață simplificată, separată de aplicația originală.

## Cloudflare Pages
Creați un repository **privat** GitHub pentru aceste fișiere. În Cloudflare Workers & Pages, alegeți Pages / Import an existing Git repository, branch `main`, build command gol, output directory `/` (sau rădăcina proiectului).

**IMPORTANT:** Activați Cloudflare Access cu o politică de acces restricționată înainte de a introduce date reale. Publicarea statică nu oferă autentificare, sincronizare sau stocare centralizată.

Modificările făcute ulterior în repository-ul conectat se publică automat prin integrarea Git. Datele aplicației rămân salvate în browserul folosit (localStorage); după schimbarea dispozitivului ele nu se sincronizează. Păstrați copii de siguranță JSON.
