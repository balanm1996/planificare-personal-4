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

Important: cheia de configurare trebuie ștearsă din secrete după crearea administratorului (`wrangler secret delete ADMIN_SETUP_KEY`). Recuperarea contului și resetarea parolei necesită încă un flux IT separat.

## Autentificare și protecție

- Nume utilizator + parolă. Parola este derivată folosind PBKDF2/SHA-256 și salt aleator; nu este stocată în clar.
- Sesiunea este păstrată prin cookie `HttpOnly`, `Secure`, `SameSite=Lax`, valabil **maximum 90 zile**. După expirare, utilizatorul se autentifică din nou. Acest lucru nu înseamnă logare pentru totdeauna.
- Doar administratorul poate adăuga conturi. Nu există înregistrare publică.
- Planificarea este protejată de API; accesul direct la `index.html` nu oferă acces la datele din D1.
- Modificări simultane: serverul folosește un număr de versiune. Dacă apar schimbări concurente, a doua salvare este refuzată în loc să suprascrie în tăcere.
- Sincronizare la 15 secunde și la revenirea în fereastră, când nu există modificări locale nesalvate.
- **Atenție:** importul JSON în această ediție înlocuiește planificarea din baza comună; verifică-l înainte. Ține copii de siguranță și folosește Time Travel D1 conform regulilor instituției.
- Pentru date instituționale cu caracter personal: obține acordul IT/DPO înainte de publicare, configurează accesul, jurnalele, politicile de retenție, backup, recuperarea conturilor și eventual MFA. Acest proiect este o implementare inițială, nu o certificare de conformitate.

## Ce nu face încă

- Nu are resetare proprie a parolei, MFA, audit complet pe modificări sau aprobări de acces de către administratorul instituției.
- Nu are sincronizare offline. Fără conexiune, schimbările sunt afișate ca nesalvate și nu trebuie presupus că s-au încărcat.
- Nu este deja publicat pe Cloudflare. Sunt necesare configurarea D1, secretul și deploy-ul de către titularul contului.

## Dezvoltare

`npm run dev` rulează Worker-ul în modul de dezvoltare, cu D1 local după aplicarea migrațiilor locale (`npx wrangler d1 migrations apply planificare_personal_4 --local`).