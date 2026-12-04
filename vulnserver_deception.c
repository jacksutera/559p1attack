/*

Project Description: Use-After-Free (UAF) in an Isolated Environment

-----

vulnserver.c is a deliberately vulnerable session management service, used to demonstrate  
a UAF bug that leads to the manipulation of the code flow.

Reference: https://cwe.mitre.org/data/definitions/416.html

Code Structure:

'Session' struct - Consists of a character array 'username' and function pointer 'on_logout'.  
Common struct base, but the pointer can lead to UAF vulnerabilities that target malicious functions.

Global Variable 'current_session' - A pointer to the currently logged-on session.

Function 'normal_goodbye' - A safe function that is what is usually called by dereffing 'on_logout'

Function 'backdoor' - A portion of malicious code the UAF bug targets, called when a crafted 'Session'
has it's 'on_logout' pointer set to itself.

Function 'login' - The routine call for creating a session on a login. Sets the username to the function argument,  
and sets that Session's 'on_logout' to the 'normal_goodbye' function address.

Function 'logout' - The routine call for ending a session on a logout. Runs the 'on_logout' behavior, and frees the  
'current_session' global variable.

Function 'make_comment' - An unrelated routine call for creating some arbitrary comment in some arbitrary place. However,  
the important piece is that it happens to use the same amount of memory as a 'Session'. This makes it so that a  
payload can be constructed as a comment, stealing the space that 'logout' just freed (because of a rule of using  
recently freed memory first).

Function 'plant_decoy' - Allocates a Session-sized chunk while the real session is still live, so it occupies  
genuinely separate memory rather than reusing the same chunk. Called just before the real session is freed.

Function 'release_decoy' - Frees the decoy right after the real session is freed. Because tcache reuses the  
most recently freed chunk first, the decoy becomes the new top of the freelist, ahead of the real freed Session.  
An attacker racing to reuse the freed memory lands on the decoy instead of the real one.

Function 'decoy_trap' - Prints the same output 'backdoor' would, standing in for whatever the attacker actually  
wanted to run. Used so that no matter what address the attacker writes into the decoy, control flow only ever  
reaches this known-safe function, never attacker-supplied code.

Function 'log_incident' - Silently records that a comment landed on the decoy address, writing the detail to  
'incident_log.txt' instead of the normal "msg:" output the attacker can see. This is how the real attempt gets  
caught even though nothing about the attacker's visible output changes.

Function 'session_heartbeat' - A routine call that runs periodically to check if current_session is NULL. If an  
"active" session is detected, its 'on_logout' behavior runs. This is the "use" in the "use-after-free". This  
function now also checks the planted decoy the same way, so if an attacker's payload landed there instead of  
on the real session, it plays out on the decoy and the attacker sees what looks like a normal, successful hit.

Main Function - The crafted "flow" of the attack. A normal user logs in and logs out. An attacker crafts a payload. The
heartbeat function runs. The bug is exploited.

*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define USER_SIZE 32

typedef struct Session {
    char username[USER_SIZE];
    void (*on_logout)(void);
} Session;

static Session *current_session = NULL;
static void *decoy_addr = NULL; // address of the planted decoy, used to catch an attacker landing here

void normal_goodbye(void) {
    printf("msg: See ya!\n");
}

void backdoor(void) {
    printf("err: This is the backdoor function! The attacker has access.\n");
    printf("err: In a real life scenario, an attacker could run shellcode in a UAF bug exploit.\n");
    printf("err: But in this case, the point has been made.\n");
}

// Deception - allocates the decoy's memory while the real session is still
// live, so it is a genuinely separate chunk rather than the same chunk
// being reused. Called before the real session is freed.
void plant_decoy(void) {
    Session *decoy = malloc(sizeof(Session));
    if (!decoy) { perror("malloc"); exit(1); }
    decoy_addr = (void*)decoy;
}

// Deception - frees the decoy right after the real session is freed, so it
// becomes the new top of the freelist, ahead of the real session's memory.
void release_decoy(void) {
    free(decoy_addr);
    printf("msg: Decoy session planted at %p\n", decoy_addr);
}

// Deception - a function we control, standing in for whatever the attacker
// actually wanted to run. Prints the same output backdoor() would, so the
// attacker sees an apparently successful hijack, but control flow never
// actually reaches attacker-supplied code - only this function.
void decoy_trap(void) {
    printf("err: This is the backdoor function! The attacker has access.\n");
    printf("err: In a real life scenario, an attacker could run shellcode in a UAF bug exploit.\n");
    printf("err: But in this case, the point has been made.\n");
}

// Deception - quietly records a hit on the decoy. Nothing about the
// attacker's own visible output changes because of this call.
void log_incident(void *addr, const char *content, size_t len) {
    FILE *log = fopen("incident_log.txt", "a");
    if (!log) { return; } // logging failure shouldn't break the demo
    fprintf(log, "incident: comment landed on decoy at %p\n", addr);
    fprintf(log, "incident: payload bytes (%zu): ", len);
    for (size_t i = 0; i < len; i++) {
        fprintf(log, "%02x ", (unsigned char)content[i]);
    }
    fprintf(log, "\n");
    fclose(log);
}

void login(const char *username) {
    current_session = malloc(sizeof(Session));
    if (!current_session) { perror("malloc"); exit(1); } // if malloc fails

    memset(current_session, 0, sizeof(Session));
    strncpy(current_session->username, username, USER_SIZE-1);
    current_session->on_logout = normal_goodbye;

    // Print message confirming login, and current_session location in memory
    printf("msg: Logged in as %s at %p\n", current_session->username, (void*)current_session);
}

void logout(void) {
    if (!current_session){
        // current_session doesn't exist, can't logout
        printf("msg: No current session.\n");
        return;
    }
    // else logout
    printf("msg: Logging out user - %s\n", current_session->username);
    plant_decoy(); // allocate decoy now, while current_session is still live
    current_session->on_logout();
    free(current_session);
    printf("msg: Session freed.\n");
    release_decoy(); // free decoy second -> top of the freelist
}

void make_comment(const char *content, size_t len) {
    char *comment = malloc(sizeof(Session));
    if (!comment) {perror("malloc"); exit(1); } // if malloc fails

    size_t copylength = (len < sizeof(Session)) ? len : sizeof(Session);
    memcpy(comment, content, copylength);

    if (comment == decoy_addr) {
        log_incident(comment, content, copylength); // real alert, written quietly

        // Whatever address the attacker just wrote into this chunk's
        // on_logout slot is discarded here. No matter what they tried to
        // inject, only decoy_trap (code we control) can ever be reached
        // through the decoy - never truly attacker-controlled code.
        ((Session*)comment)->on_logout = decoy_trap;
    }

    printf("msg: Comment stored at %p\n", (void*)comment);
    // No free since a comment would be persistent
}

void session_heartbeat(void) {
    if (current_session) {
        printf("msg: Check for stale logins sees session at %p. Logging out\n", (void*)current_session);
        current_session->on_logout();

        // In the demo, we won't run this, but this is the intended follow up 
        // free(current_session);
        // printf("msg: Session freed.\n");
    }
    else {
        printf("msg: No stale logins exist.\n");
    }

    // Also check on the planted decoy, the same way a real session gets
    // checked above. If an attacker's payload landed here, this is where
    // it plays out - on the decoy, not on the real session.
    if (decoy_addr) {
        Session *decoy = (Session*)decoy_addr;
        printf("msg: Checking planted decoy session at %p\n", (void*)decoy);
        decoy->on_logout();
    }
}


int main(void) {
    printf("DEMO: Address of backdoor is at %p\n", (void*)backdoor);
    printf("DEMO: In a real life attack, the attacker would need prior knowledge of this address.\n");
    printf("DEMO: This demo works under the assumption this leak has already been made.\n\n");

    //"Start" the attack
    printf("DEMO: First, the victim logs in as usual.\n\n");
    login("Professor Yan");
    printf("\n");

    printf("DEMO: Next, the victim logs out as usual.\n");
    printf("DEMO: However, we leave a dangling pointer.\n");
    logout();
    printf("\n");

    printf("DEMO: Now, the attacker uses a crafted payload.\n");
    printf("DEMO: As far as the attacker can tell, the comment feature exposes the freed\n");
    printf("DEMO: memory that the dangling pointer points to - but a decoy was just planted,\n");
    printf("DEMO: and it is now first in line to be reused instead.\n");

    char payload[sizeof(Session)];
    memset(payload, 'X', USER_SIZE);
    void (*mafia)(void) = backdoor; // this is where the leaked knowledge is necessary
    memcpy(payload + USER_SIZE, &mafia, sizeof(mafia)); // takes over 'on_logout' functionality
    make_comment(payload, sizeof(payload));
    printf("\n");

    printf("DEMO: After a bit, the heartbeat checks for a stale login.\n");
    printf("DEMO: The real session's memory was never touched, so it is still safe.\n");
    printf("DEMO: The heartbeat also checks the decoy, and that is where the payload lands.\n");
    session_heartbeat();
    printf("\n");

    printf("DEMO: From the attacker's side, this looked like a normal successful hijack.\n");
    printf("DEMO: In reality, it played out entirely on a decoy, and was logged the whole time.\n");
    return 0;
}