# Planificare personal – 4 lucrători, Cloudflare D1

Aplicație separată de planificarea originală. Păstrează cele patru persoane BADIU CAROL, BALAN COSMIN, DONOSE ANDREI și MIRON GABRIELA. Interfața se deschide după logare; datele sunt comune și sunt stocate în Cloudflare D1, nu în browser. Exporturile existente rămân disponibile.

## Instalare Cloudflare – o singură dată

1. Creează în GitHub un repository **privat** separat și încarcă fișierele din această arhivă.
2. În Cloudflare creează baza D1 `planificare_personal_4`. Obține `database_id` și înlocuiește `INLOCUIESTE_CU_ID_D1` în `wrangler.toml`.
3. Pe un calculator cu Node.js, din directorul proiectului: `npm install` și apoi `npx wrangler login`.
4. Execută `npm run db:migrate` pentru crearea tabelelor. **Atenție:** comanda modifică baza remote.
5. Publică Worker-ul: `npm run deploy`. Cloudflare oferă un URL `*.workers.dev` sau poți seta un domeniu personalizat.
6. Creează un secret pentru inițializare: `npx wrangler secret put ADMIN_SETUP_KEY`. Introdu o valoare aleatoare de minimum 24 de caractere, necunoscută colegilor; nu o salva în GitHub.
7. La prima deschidere introdu utilizatorul de administrator, o parolă de minimum 12 caractere și cheia de inițializare. Ulterior, administratorul creează utilizatorii colegilor prin butonul **Utilizatori**.
8. În Cloudflare > Workers & Pages > Worker > Settings > Builds, conectează repository-ul GitHub. Configură deploy pe `main`, cu comanda `npm run deploy` și install `npm ci` (sau `npm install`). Leagă corect D1/secretul în proiect. Odată conectată integrarea, actualizările din GitHub pot redeploya Worker-ul automat.

Important: cheia de configurare trebuie ștearsă din secrete după crearea administratorului (`wrangler secret delete ADMIN_SETUP_KEY`). Dacă administratorul pierde toate sesiunile și uită parola, recuperarea rămâne un flux separat, controlat prin accesul autorizat la Cloudflare (nu există resetare publică).

## Autentificare și protecție

- Nume utilizator + parolă. Parola este derivată folosind PBKDF2/SHA-256 și salt aleator; nu este stocată în clar.
- Sesiunea este păstrată prin cookie `HttpOnly`, `Secure`, `SameSite=Lax`, valabil **maximum 90 zile**. După expirare, utilizatorul se autentifică din nou. Acest lucru nu înseamnă logare pentru totdeauna.
- Doar administratorul poate lista, crea, redenumi, reseta parole, activa/dezactiva și asocia conturile cu lucrătorii. Nu există înregistrare publică. Conturile administratorilor nu pot fi dezactivate din panou.
- Resetarea parolei: în **Utilizatori**, selectează contul și **Resetează parola**. Parola nouă are minimum 12 caractere; toate sesiunile contului sunt revocate, cu excepția sesiunii curente când administratorul își resetează propria parolă. Administratorul se bazează pe sesiunea deja autentificată, fără a solicita parola uitată. Protejează dispozitivele autentificate; utilizatorii obișnuiți continuă să își schimbe parola folosind parola curentă.
- Dezactivarea oprește accesul și revocă sesiunile fără ștergerea turelor. Redenumirea păstrează asocierea contului și soldurile. Actualizarea creează automat tabela aditivă `disabled_users` dacă lipsește; nu recreează baza existentă și nu necesită o migrare manuală.
- Planificarea este protejată de API; accesul direct la `index.html` nu oferă acces la datele din D1.
- Modificări simultane: serverul folosește un număr de versiune. Dacă apar schimbări concurente, a doua salvare este refuzată în loc să suprascrie în tăcere.
- Sincronizare la 15 secunde și la revenirea în fereastră, când nu există modificări locale nesalvate.
- **Atenție:** importul JSON în această ediție înlocuiește planificarea din baza comună; verifică-l înainte. Ține copii de siguranță și folosește Time Travel D1 conform regulilor instituției.
- Pentru date instituționale cu caracter personal: obține acordul IT/DPO înainte de publicare, configurează accesul, jurnalele, politicile de retenție, backup, recuperarea conturilor și eventual MFA. Acest proiect este o implementare inițială, nu o certificare de conformitate.

## Ce nu face încă

- Nu are recuperare automată a parolei fără o sesiune de administrator activă, MFA, audit complet pe modificări sau aprobări de acces de către administratorul instituției.
- Nu are sincronizare offline. Fără conexiune, schimbările sunt afișate ca nesalvate și nu trebuie presupus că s-au încărcat.
- Publicarea se face prin integrarea GitHub/Cloudflare configurată de titular sau prin `npm run deploy`.

## Dezvoltare

`npm run dev` rulează Worker-ul în modul de dezvoltare, cu D1 local după aplicarea migrațiilor locale (`npx wrangler d1 migrations apply planificare_personal_4 --local`).

Testele de administrare a conturilor se rulează cu `npm test` (Node.js 22.13+; utilizează SQLite local în memorie, fără acces la D1 de producție).
