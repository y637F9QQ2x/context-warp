# context-warp

Cross-process shellcode execution via APC CONTEXT manipulation.

## Mechanism

NtQueueApcThreadEx2 delivers an APC whose callback receives a **writable
CONTEXT pointer in r9** (4th register argument, undocumented in the
standard PAPCFUNC signature).  An 8-byte position-independent stub writes
the shellcode address (passed via SysArg1/rcx) into CONTEXT.Rip (+0xF8).
On return, NtContinueEx restores the modified CONTEXT, redirecting thread
execution to the shellcode.

Payload delivery uses pagefile-backed section mapping (local RW write,
remote RX map) for strict W^X compliance.

### Undocumented findings (build 29716)

1. Flag 0x2 (CALLBACK_DATA_CONTEXT) is blocked from user mode; the kernel
   flag mask 0xFFFEFFFE rejects it (STATUS_INVALID_PARAMETER).
2. Flag 0x10000 is the actual callback-data-context trigger from user mode.
3. r9 CONTEXT pointer is universally available in ALL APC callbacks
   (flag=0 included), making the mechanism work without special flags.
4. Rip modification persists through NtContinueEx. Confirmed both
   same-process and cross-process.
5. Works identically as admin and standard user.

### APC callback stub (8 bytes)

```
mov [r9+0xF8], rcx   ; CONTEXT.Rip = rcx (shellcode address)
ret                   ; -> NtContinueEx restores modified CONTEXT
```

## Telemetry profile

### ETW-TI events

| Event            | Fires? | Notes                                   |
|------------------|--------|-----------------------------------------|
| MapViewRemote    | YES    | NtMapViewOfSection to target (low prio) |
| QueueApcThread   | YES    | NtQueueApcThreadEx2                     |
| ALLOCVM_REMOTE   | NO     | No VirtualAlloc on target               |
| WRITEVM_REMOTE   | NO     | Write to local view only                |
| SetContextThread | NO     | NtContinueEx gap (Praetorian 2025)      |
| PROTECTEXECVM    | NO     | Direct RX mapping, no protection change |

### Minifilter IRPs

None.  No filesystem I/O.

### Kernel callbacks

| Callback              | Triggered? | Notes                        |
|-----------------------|------------|------------------------------|
| ObRegisterCallbacks   | YES        | Process + thread handle open |
| PsSetCreateProcess... | NO         | No process creation          |
| PsSetCreateThread...  | NO         | No thread creation           |

### Handle access masks

| Handle  | Access mask      | Hex    |
|---------|------------------|--------|
| Process | VM_OPERATION     | 0x0008 |
| Thread  | SET_CONTEXT      | 0x0010 |
| Section | MAP_READ\|WRITE\|EXECUTE | 0x000E |

### User-mode hook evasion

All NT API calls via indirect syscall (Hell's Hall SSN resolution +
ntdll syscall;ret gadget) with return-address spoofing.

### Known detection surface

- Two ETW-TI events (MapViewRemote + QueueApcThread) fire but are
  insufficient alone for correlation-based detection rules.
- Section created with PAGE_EXECUTE_READWRITE (0x40) max protection.
  This is required for the shared-section W^X pattern (local RW +
  remote RX) but is logged as anomalous in kernel telemetry.  No
  single view is ever simultaneously W+X.
- MEM_MAPPED payload in target (not MEM_IMAGE).  Detectable by memory
  provenance scanners if the mapped region is inspected.
- ObRegisterCallbacks sees the process/thread handle opens with
  minimal access masks.

## Build

```
make            # -> context_warp.x64.o
make verify     # -> OPSEC checks (DFR, strings, CRT)
make test       # -> standalone .exe for debugging
```

Requires x86_64-w64-mingw32-gcc.

## Usage

```
inline-execute context_warp.x64.o <pid> <tid> <shellcode>
```

Arguments:
1. `pid` (int) -- target process ID
2. `tid` (int) -- target thread ID (must be in the target process)
3. `shellcode` (binary) -- raw shellcode payload

The target thread receives a special user APC (flag 0x1) that delivers
immediately without requiring an alertable wait state.

## OPSEC notes

- Zero NTDLL$/KERNEL32$ DFR symbols in the COFF object.
- Zero plaintext API name strings; all resolved by DJB2 hash.
- Strict W^X: local RW view unmapped before remote RX view is created.
- Minimum access masks: PROCESS_VM_OPERATION + THREAD_SET_CONTEXT.
- No VirtualAllocEx, NtWriteVirtualMemory, or NtSetContextThread calls.
- Handle lifetime minimized: all handles closed immediately after APC queue.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
