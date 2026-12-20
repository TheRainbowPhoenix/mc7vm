FUNCTION_BLOCK FB_Slice
VAR w : WORD; d : DWORD; ok : INT; b : BYTE; END_VAR
ok := 0; w := 16#1238; d := 16#A1B2C3D4;
IF w.%X3 AND NOT w.%X0 AND w.%X12 THEN ok := ok + 1; END_IF;
b := w.%B1; IF b = 16#12 THEN ok := ok + 2; END_IF;
b := d.%B0; IF b = 16#D4 THEN ok := ok + 4; END_IF;
w.%X0 := TRUE; IF w = 16#1239 THEN ok := ok + 8; END_IF;
IF d.%W1 = 16#A1B2 THEN ok := ok + 16; END_IF;
END_FUNCTION_BLOCK
