__attribute__((tls_model("initial-exec"))) static _Thread_local int sx = 100;
__attribute__((tls_model("initial-exec"))) static _Thread_local int sz;

int tls_shared_get(void) { return sx + sz; }
void tls_shared_set(int v) { sx = v; sz = 1; }
