FUNCTION_BLOCK FB_Sem2
VAR c1 : CTU; q : BOOL; q2 : BOOL; ok : INT; END_VAR
ok := 0;
c1(CU := TRUE, R := FALSE, PV := 1); q := c1.Q; q2 := c1.QD;
IF q AND NOT q2 THEN ok := 1; END_IF;
END_FUNCTION_BLOCK
