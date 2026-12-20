FUNCTION_BLOCK FB_NS
VAR v : INT; r : REAL; k : INT; ok : INT; d : DINT; END_VAR
ok := 0; v := 13824;
r := NORM_X(MIN := 0, VALUE := v, MAX := 27648);
IF r = 0.5 THEN ok := ok + 1; END_IF;
k := SCALE_X(MIN := 0, VALUE := r, MAX := 100);
IF k = 50 THEN ok := ok + 2; END_IF;
d := SCALE_X(MIN := 10, VALUE := 0.25, MAX := 50);
IF d = 20 THEN ok := ok + 4; END_IF;
IF NORM_X(MIN := 0, VALUE := 25, MAX := 100) + INT_TO_REAL(SCALE_X(MIN := 0, VALUE := 0.5, MAX := 100)) = 50.25 THEN ok := ok + 8; END_IF;
END_FUNCTION_BLOCK
