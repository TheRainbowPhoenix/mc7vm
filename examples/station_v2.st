FUNCTION Scale : REAL
VAR_INPUT
    raw : INT;
END_VAR
    Scale := INT_TO_REAL(raw) * 100.0 / 27648.0;
END_FUNCTION

FUNCTION_BLOCK Motor
VAR_INPUT
    start : BOOL;
    stop : BOOL;
    interlock : BOOL;
END_VAR
VAR_OUTPUT
    run : BOOL;
    starts : DINT;
END_VAR
VAR
    runScans : DINT;
    lastRun : BOOL;
END_VAR
    IF stop OR NOT interlock THEN
        run := FALSE;
    ELSIF start THEN
        run := TRUE;
    END_IF;
    IF run AND NOT lastRun THEN
        starts := starts + 1;
    END_IF;
    IF run THEN
        runScans := runScans + 1;
    END_IF;
    lastRun := run;
END_FUNCTION_BLOCK

FUNCTION_BLOCK Hysteresis
VAR_INPUT
    value : REAL;
    low : REAL;
    high : REAL;
END_VAR
VAR_OUTPUT
    q : BOOL;
END_VAR
    IF value >= high THEN
        q := TRUE;
    ELSIF value <= low THEN
        q := FALSE;
    END_IF;
END_FUNCTION_BLOCK

FUNCTION_BLOCK Blinker
VAR_INPUT
    n : INT;
END_VAR
VAR_OUTPUT
    q : BOOL;
END_VAR
VAR
    cnt : INT;
END_VAR
    cnt := cnt + 1;
    IF cnt >= n THEN
        cnt := 0;
        q := NOT q;
    END_IF;
END_FUNCTION_BLOCK

PROGRAM Station
VAR
    pump1 : Motor;
    pump2 : Motor;
    levelSw : Hysteresis;
    alarmBlink : Blinker;
    level : REAL;
    mode : INT;
    history : ARRAY[0..7] OF REAL;
    idx : INT;
    cycles : DINT;
END_VAR
VAR RETAIN
    totalCycles : DINT;     (* survives power cycles: counts every scan since the first download *)
END_VAR
    level := Scale(raw := %IW64);
    levelSw(value := level, low := 20.0, high := 80.0);
    pump1(start := %I0.0 OR levelSw.q, stop := %I0.1, interlock := NOT %I0.2);
    pump2(start := levelSw.q AND level > 90.0, stop := %I0.1 OR level < 30.0, interlock := NOT %I0.2);
    alarmBlink(n := 5);
    %Q0.0 := pump1.run;
    %Q0.1 := pump2.run;
    %Q0.2 := %I0.2 AND alarmBlink.q;
    IF pump1.run AND pump2.run THEN
        mode := 2;
    ELSIF pump1.run OR pump2.run THEN
        mode := 1;
    ELSE
        mode := 0;
    END_IF;
    CASE mode OF
        0: %Q0.3 := FALSE;
        1, 2: %Q0.3 := TRUE;
    END_CASE;
    history[idx] := level;
    idx := idx + 1;
    IF idx > 7 THEN
        idx := 0;
    END_IF;
    cycles := cycles + 2;                       (* v2: changed logic, same interface *)
    totalCycles := totalCycles + 1;
    %QW80 := REAL_TO_INT(level * 10.0);
    %QB1 := INT_TO_BYTE(mode + 10);             (* v2 marker on the outputs *)
END_PROGRAM
