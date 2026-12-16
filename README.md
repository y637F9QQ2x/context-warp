# context-warp

Cross-process shellcode execution via APC CONTEXT manipulation. Chains NtQueueApcThreadEx2 with the undocumented r9 CONTEXT pointer to redirect thread execution through NtContinueEx without triggering SetContextThread ETW-TI events.

## Primitive

APC callbacks queued via NtQueueApcThreadEx2 receive a writable CONTEXT pointer in r9 (4th register argument), undocumented in the standard PAPCFUNC signature. An 8-byte position-independent stub writes the shellcode address (passed via rcx/SysArg1) into CONTEXT.Rip (+0xF8). On APC return, NtContinueEx restores the modified CONTEXT, redirecting thread execution to the shellcode.

Combined with pagefile-backed section W^X mapping (local RW write, remote RX map), the entire injection chain avoids ALLOCVM_REMOTE, WRITEVM_REMOTE, SetContextThread, and PROTECTEXECVM ETW-TI events.

### Novel findings (build 29716)

- Flag 0x2 (CALLBACK_DATA_CONTEXT) is blocked from user mode. Kernel flag validation mask 0xFFFEFFFE explicitly rejects it (STATUS_INVALID_PARAMETER).
- Flag 0x10000 is the actual callback-data-context trigger from user mode (not 0x2).
- r9 CONTEXT pointer is universally available in ALL APC callbacks, making the mechanism work without special flags.
- Rip modification persists through NtContinueEx -- confirmed both same-process and cross-process.
- P4Home (+0x18) holds the APC callback address (not flags). P5Home (+0x20) holds internal APC flags. KiUserCallForwarder performs CFG check on P4Home.

## Usage

```
beacon> inline-execute context-warp.x64.o <pid> <tid> <shellcode>
```

Arguments:
1. `int` -- target process ID
2. `int` -- target thread ID (thread to receive the APC)
3. `b-binary` -- shellcode payload

The target thread must be in an alertable wait state, or the QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC flag (0x1) delivers immediately without requiring an alertable wait.

## Injection Flow

1. Open target process with PROCESS_VM_OPERATION only (no VM_WRITE requested)
2. Open target thread with THREAD_SET_CONTEXT
3. Create pagefile-backed section (SEC_COMMIT)
4. Map RW view locally -- write 8-byte APC stub + shellcode
5. Unmap local view (payload committed to section, reduces forensic residue)
6. Map RX view in target process (strict W^X, no protection change)
7. Queue APC via NtQueueApcThreadEx2 -- stub redirects CONTEXT.Rip to shellcode

## OPSEC

All NT APIs resolved via PEB walk + DJB2 hash (zero string residue). All syscalls dispatched through Hell's Hall SSN resolution + indirect syscall gadget in ntdll. Return-address spoofing on all calls via ntdll RET gadget trampoline.

### ETW-TI event profile

| Event | Fires | Notes |
|---|---|---|
| MapViewRemote | Yes | Low monitoring priority |
| QueueApcThread | Yes | Unavoidable for APC delivery |
| ALLOCVM_REMOTE | No | No VirtualAlloc on target |
| WRITEVM_REMOTE | No | Write to local view only |
| SetContextThread | No | NtContinueEx gap (Praetorian 2025) |
| PROTECTEXECVM | No | Direct RX mapping, no protection change |

### Handle access masks

| Handle | Access | Justification |
|---|---|---|
| Process | PROCESS_VM_OPERATION (0x0008) | NtMapViewOfSection into target |
| Thread | THREAD_SET_CONTEXT (0x0010) | NtQueueApcThreadEx2 |

### Minifilter IRPs

None. No file I/O performed.

### Kernel callbacks

- `ObRegisterCallbacks`: fires on NtOpenProcess + NtOpenThread (unavoidable, minimized access masks)
- `PsSetCreateProcessNotifyRoutine`: not triggered (no process creation)
- `PsSetCreateThreadNotifyRoutine`: not triggered (no thread creation)

### Sigma / detection mapping

- `QueueApcThread` from non-image memory (MEM_PRIVATE) is flaggable but requires specific telemetry
- `MapViewRemote` + `QueueApcThread` correlation possible but high false-positive rate without ALLOCVM/WRITEVM chain
- No `SetContextThread` event means standard injection-chain correlation rules do not trigger

### Memory protection discipline

- Section created with PAGE_EXECUTE_READWRITE (minimum for dual-view W^X pattern)
- Local view: PAGE_READWRITE (write only, never executable)
- Remote view: PAGE_EXECUTE_READ (execute only, never writable)
- No single page is ever simultaneously W+X

### Limitations

- BOF code runs on beacon heap (MEM_PRIVATE) -- structural constraint, detectable by memory provenance scanners
- Section MaximumProtection PAGE_EXECUTE_READWRITE is logged by kernel telemetry as anomalous
- QueueApcThread ETW-TI event cannot be suppressed
- Requires knowledge of target PID + TID

## Build

Requires x86_64-w64-mingw32 cross-compiler.

```
make
```

Verify OPSEC compliance:

```
make verify
```

## License

MIT
