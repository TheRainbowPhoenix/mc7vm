(* Alarm demo, ST part: the FUNCTION_BLOCK AlarmFB raises and clears alarm 2 every `period` ms (TIME_TCK, SFC 64) through
   Program_Alarm (SFB 108; %M10.1 mirrors its SIG) and
   toggles the phase bit (%M10.2) the LAD block AlarmLad turns into alarm 1 (%M10.0) every third period. Alarm bits live in M
   memory so z7's process image shows them; the vPLC host publishes their edges as alarm instances through zOMSp. *)
FUNCTION_BLOCK AlarmFB
VAR_INPUT
    period : DINT := 2000;                 (* ms *)
END_VAR
VAR
    last : DINT;
    toggles : DINT;
    alarm2 : Program_Alarm;                (* SFB 108: TIA-style system block call *)
END_VAR
VAR_TEMP
    now : DINT;
END_VAR
    now := TIME_TO_DINT(TIME_TCK());       (* system time, ms *)
    IF now - last >= period THEN
        last := now;
        toggles := toggles + 1;
        %M10.1 := NOT %M10.1;              (* alarm 2: raised / cleared by the FB *)
        IF (toggles MOD 3) = 0 THEN
            %M10.2 := NOT %M10.2;          (* phase for the LAD network: alarm 1 *)
        END_IF;
    END_IF;
    %MD14 := DINT_TO_DWORD(toggles);
    alarm2(SIG := %M10.1);
END_FUNCTION_BLOCK

PROGRAM Main
VAR
    fb : AlarmFB;
END_VAR
    fb(period := 2000);
END_PROGRAM
