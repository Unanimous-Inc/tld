extern int ext_data;
int gvar = 5;
int get(void) { return ext_data + gvar; }
int _start(void) { return get(); }
