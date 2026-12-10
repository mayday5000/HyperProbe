# Call graphs

Key control-flow graphs for the boot path, the stage machine, and the page walker.
These diagrams are the authoritative overview; Doxygen also emits per-function
caller/callee graphs when Graphviz (`dot`) is installed.

## Boot a target

```mermaid
flowchart TD
    A[HpBootTarget] --> B{kind}
    B -->|Iso| C[HpStartIso]
    B -->|Efi| D[HpStartEfiImage]
    B -->|Kernel| E[build cmdline]
    E --> D
    C --> F[Register RAM disk]
    F --> G[ConnectController]
    G --> H[locate SimpleFs under RAM disk]
    H --> D
    D --> I[LoadImage]
    I --> J{Secure Boot ok?}
    J -->|no| K[UnloadImage / return error]
    J -->|yes| L[attach LoadOptions]
    L --> M[StartImage]
```

## Stage transition

```mermaid
flowchart TD
    A[C caller] --> B[HpStageSet]
    B --> C[Machine::advance]
    C --> D[can_transition]
    D -->|illegal| E[warn + return FALSE]
    D -->|legal| F[update cur_ / resume_]
    F --> G[gHpRt.Stage = to]
    G --> H[return TRUE]
```

## Page-table walk

```mermaid
flowchart TD
    A[HpPageWalk] --> B[HpPageLevelShift]
    A --> C[HpPageTableIndex]
    C --> D[HpPageTableEntryAddress]
    D --> E[ReadPhys]
    E -->|fail| F[FaultLevel = level]
    E -->|ok| G{Present?}
    G -->|no| F
    G -->|yes| H[HpAccumulatePermissions]
    H --> I{HpIsLeafEntry?}
    I -->|yes| J[fill PA / perms / return TRUE]
    I -->|no| K[table = next level]
    K --> B
```
