/*
 * ids.h - Contrat commun du Mini-IDS
 * ----------------------------------
 * Ce fichier est LE point d'accord entre les deux binomes :
 *   - Etape 1 (Lecteur)   : remplit des LogEntry      -> src/parser.c
 *   - Etape 2 (Detective) : produit des Alert         -> src/detector.c
 *   - Etape 3 (commun)    : affichage + main          -> src/main.c
 * Ne modifiez ce fichier qu'a deux, et committez-le en premier.
 */
#ifndef IDS_H
#define IDS_H

#define MAX_IP_LEN       46     /* assez grand pour de l'IPv6 */
#define MAX_USER_LEN     32
#define MAX_LINE_LEN     1024
#define MAX_MSG_LEN      256
#define MAX_ENTRIES      10000
#define MAX_ALERTS       1000

/* Seuils de detection (utilises par le Detective) */
#define BRUTEFORCE_THRESHOLD   5   /* echecs depuis une meme IP => alerte */
#define USERSCAN_THRESHOLD     3   /* "invalid user" distincts depuis une IP */

/* ---------- Etape 1 : donnees extraites du log ---------- */

typedef enum {
    EVT_UNKNOWN = 0,     /* ligne ignoree / non reconnue          */
    EVT_LOGIN_FAILED,    /* "Failed password for <user> ..."      */
    EVT_LOGIN_INVALID,   /* "Failed password for invalid user ..." */
    EVT_LOGIN_OK         /* "Accepted password|publickey ..."     */
} EventType;

typedef struct {
    int       line_no;                 /* numero de ligne dans le fichier */
    char      timestamp[16];           /* ex: "Nov 12 08:05:02"            */
    char      ip[MAX_IP_LEN];          /* ex: "203.0.113.45"               */
    char      user[MAX_USER_LEN];      /* ex: "root"                       */
    EventType type;
} LogEntry;

/* ---------- Etape 2 : alertes produites ---------- */

typedef enum {
    SEV_INFO = 0,
    SEV_WARNING,
    SEV_CRITICAL
} Severity;

typedef struct {
    Severity sev;
    char     ip[MAX_IP_LEN];
    char     message[MAX_MSG_LEN];
} Alert;

/* ---------- Fonctions a implementer ---------- */

/* [parser.c - Lecteur]
 * Analyse UNE ligne. Remplit *out et retourne 1 si la ligne est
 * pertinente (echec / succes de connexion), 0 sinon. */
int parse_line(const char *line, int line_no, LogEntry *out);

/* [parser.c - Lecteur]
 * Lit tout le fichier, remplit entries[] (max = capacite du tableau).
 * Retourne le nombre d'entrees stockees, ou -1 si le fichier est illisible. */
int parse_log_file(const char *path, LogEntry *entries, int max);

/* [detector.c - Detective]
 * Applique les regles sur entries[0..n-1], remplit alerts[].
 * Retourne le nombre d'alertes generees. */
int analyze_entries(const LogEntry *entries, int n, Alert *alerts, int max_alerts);

/* [main.c - commun] affichage du rapport (couleurs ANSI) */
void print_report(const Alert *alerts, int n_alerts, int n_entries);

#endif /* IDS_H */
