/*
 * detector.c - ETAPE 2 : le "Detective"
 * Recoit le tableau de LogEntry (deja propre) et applique les regles.
 *
 * Regles minimales :
 *   R1 Brute-force   : >= BRUTEFORCE_THRESHOLD echecs depuis une meme IP  -> CRITICAL
 *   R2 Scan d'users  : >= USERSCAN_THRESHOLD "invalid user" depuis une IP -> WARNING
 *   R3 Succes apres echecs : une IP qui reussit apres >= seuil echecs     -> CRITICAL (compromission !)
 *   R4 Tentative root: echec sur le compte "root"                         -> WARNING
 *
 * Principe : une seule alerte par IP, la plus grave (R3 > R1 > R2 > R4).
 * Passe 1 : on parcourt le log dans l'ordre et on remplit des compteurs par IP.
 * Passe 2 : on parcourt les compteurs et on cree les alertes.
 */
#include <stdio.h>
#include <string.h>
#include "ids.h"

#define MAX_IPS 256   /* nombre max d'IP differentes suivies */

typedef struct {
    char ip[MAX_IP_LEN];
    int  fails;           /* echecs "Failed password" (user existant)      */
    int  invalid;         /* echecs "invalid user"                         */
    int  root_fails;      /* echecs sur le compte root                     */
    int  fails_before_ok; /* nb d'echecs avant un succes (0 = pas de R3)   */
} IpStats;

/* Petit utilitaire pour ajouter une alerte (utilisable par le Detective). */
static int add_alert(Alert *alerts, int n, int max,
                     Severity sev, const char *ip, const char *msg)
{
    if (n >= max) return n;
    alerts[n].sev = sev;
    snprintf(alerts[n].ip, sizeof alerts[n].ip, "%s", ip);
    snprintf(alerts[n].message, sizeof alerts[n].message, "%s", msg);
    return n + 1;
}

/* Retrouve les compteurs d'une IP, ou les cree si c'est la premiere fois.
 * Retourne NULL si le tableau est plein. */
static IpStats *find_or_add(IpStats *stats, int *n_stats, const char *ip)
{
    for (int i = 0; i < *n_stats; i++)
        if (strcmp(stats[i].ip, ip) == 0)
            return &stats[i];

    if (*n_stats >= MAX_IPS)
        return NULL;

    IpStats *s = &stats[(*n_stats)++];
    memset(s, 0, sizeof *s);
    snprintf(s->ip, sizeof s->ip, "%s", ip);
    return s;
}

int analyze_entries(const LogEntry *entries, int n, Alert *alerts, int max_alerts)
{
    IpStats stats[MAX_IPS];
    int  n_stats  = 0;
    int  n_alerts = 0;
    char msg[MAX_MSG_LEN];

    /* ---- Passe 1 : compter, dans l'ordre du log ---- */
    for (int i = 0; i < n; i++) {
        const LogEntry *e = &entries[i];
        IpStats *s = find_or_add(stats, &n_stats, e->ip);
        if (s == NULL)
            continue;

        switch (e->type) {
        case EVT_LOGIN_FAILED:
            s->fails++;
            if (strcmp(e->user, "root") == 0)
                s->root_fails++;
            break;

        case EVT_LOGIN_INVALID:
            s->invalid++;
            break;

        case EVT_LOGIN_OK:
            /* R3 : on ne retient que les echecs AVANT ce succes */
            if (s->fails_before_ok == 0 && s->fails >= BRUTEFORCE_THRESHOLD)
                s->fails_before_ok = s->fails;
            break;

        default:
            break;
        }
    }

    /* ---- Passe 2 : une alerte par IP, la plus grave ---- */
    for (int i = 0; i < n_stats; i++) {
        const IpStats *s = &stats[i];

        if (s->fails_before_ok > 0) {                       /* R3 */
            snprintf(msg, sizeof msg,
                     "Compromission probable : connexion reussie apres %d echecs",
                     s->fails_before_ok);
            n_alerts = add_alert(alerts, n_alerts, max_alerts, SEV_CRITICAL, s->ip, msg);
        } else if (s->fails >= BRUTEFORCE_THRESHOLD) {      /* R1 */
            snprintf(msg, sizeof msg,
                     "Brute-force : %d echecs de connexion", s->fails);
            n_alerts = add_alert(alerts, n_alerts, max_alerts, SEV_CRITICAL, s->ip, msg);
        } else if (s->invalid >= USERSCAN_THRESHOLD) {      /* R2 */
            snprintf(msg, sizeof msg,
                     "Scan d'utilisateurs : %d tentatives sur des comptes inexistants",
                     s->invalid);
            n_alerts = add_alert(alerts, n_alerts, max_alerts, SEV_WARNING, s->ip, msg);
        } else if (s->root_fails > 0) {                     /* R4 */
            snprintf(msg, sizeof msg,
                     "Tentative sur root : %d echec(s)", s->root_fails);
            n_alerts = add_alert(alerts, n_alerts, max_alerts, SEV_WARNING, s->ip, msg);
        }
    }

    return n_alerts;
}
