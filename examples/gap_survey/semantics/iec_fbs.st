FUNCTION_BLOCK FB_Sem
VAR c1 : CTU; d1 : CTD; r : R_TRIG; f : F_TRIG; rs1 : RS; sr1 : SR; ok : INT; e1 : BOOL; e2 : BOOL; e3 : BOOL; e4 : BOOL; END_VAR
ok := 0;
c1(CU := TRUE, R := FALSE, PV := 2); c1(CU := FALSE, R := FALSE, PV := 2); c1(CU := TRUE, R := FALSE, PV := 2);
IF c1.CV = 2 AND c1.Q THEN ok := ok + 1; END_IF;
c1(CU := TRUE, R := TRUE, PV := 2);
IF c1.CV = 0 AND NOT c1.Q THEN ok := ok + 2; END_IF;
d1(CD := FALSE, LD := TRUE, PV := 1); d1(CD := TRUE, LD := FALSE, PV := 1);
IF d1.CV = 0 AND d1.Q THEN ok := ok + 4; END_IF;
r(CLK := FALSE); r(CLK := TRUE); e1 := r.Q; r(CLK := TRUE); e2 := r.Q;
IF e1 AND NOT e2 THEN ok := ok + 8; END_IF;
f(CLK := TRUE); f(CLK := FALSE); e3 := f.Q;
IF e3 THEN ok := ok + 16; END_IF;
rs1(S := TRUE, R1 := TRUE); e1 := rs1.Q1; rs1(S := TRUE, R1 := FALSE); e2 := rs1.Q1; rs1(S := FALSE, R1 := FALSE); e3 := rs1.Q1;
IF NOT e1 AND e2 AND e3 THEN ok := ok + 32; END_IF;
sr1(S1 := TRUE, R := TRUE); e4 := sr1.Q1;
IF e4 THEN ok := ok + 64; END_IF;

END_FUNCTION_BLOCK
