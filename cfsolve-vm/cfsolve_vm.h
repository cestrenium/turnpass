/* cfsolve_vm.h */
#ifndef CFSOLVE_VM_H
#define CFSOLVE_VM_H
#ifdef __cplusplus
extern "C" {
#endif
#define CFSOLVE_OK 0
#define CFSOLVE_ERR_INVALID_INPUT 1
#define CFSOLVE_ERR_DEOBFUSCATION 2
#define CFSOLVE_ERR_PARSE 3
#define CFSOLVE_ERR_VM_NOT_FOUND 4
#define CFSOLVE_ERR_INTERNAL 5
const char* cfsolve_analyze(const char* orch_js, const char* page_url, const char* initial_program, int* error_code);
void cfsolve_free(char* ptr);
#ifdef __cplusplus
}
#endif
#endif
