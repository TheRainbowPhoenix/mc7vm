(* ST counterparts of the SIMATIC AX system libraries (@ax/system-math, -conversion, -counters, -timer, -edgedetection, -bitaccess,
   -bistable) plus the language features a library or an application uses.  One feature per block: tools/gap_survey.py compiles
   each block with zymatik and loads / runs it on mc7vm. *)
FUNCTION F_Math : LREAL
VAR_INPUT x : LREAL; END_VAR
F_Math := ABS(x) + SQRT(ABS(x)) + SIN(x) + COS(x) + ATAN(x) + EXP(0.5) + LN(2.0) + MIN(x, 1.0) + MAX(x, 2.0);
END_FUNCTION
FUNCTION F_Trunc : DINT
VAR_INPUT x : REAL; END_VAR
F_Trunc := TRUNC(x) + REAL_TO_DINT(x) + ROUND(x) + CEIL(x) + FLOOR(x);
END_FUNCTION
FUNCTION F_NormScale : REAL
VAR_INPUT v : INT; END_VAR
F_NormScale := NORM_X(MIN := 0, VALUE := v, MAX := 27648) + INT_TO_REAL(SCALE_X(MIN := 0, VALUE := 0.5, MAX := 100));
END_FUNCTION
FUNCTION F_Mod : INT
VAR_INPUT a : INT; b : INT; END_VAR
F_Mod := a MOD b + a / b + a ** 2;
END_FUNCTION
FUNCTION F_Bits : BOOL
VAR_INPUT w : WORD; END_VAR
F_Bits := w.%X3 OR (SHL(IN := w, N := 2) = 16#10) OR (ROL(IN := w, N := 1) = 0);
END_FUNCTION
FUNCTION_BLOCK FB_Counter
VAR_INPUT cu : BOOL; cd : BOOL; r : BOOL; END_VAR
VAR c1 : CTU; c2 : CTD; c3 : CTUD; q : BOOL; END_VAR
c1(CU := cu, R := r, PV := 5);
c2(CD := cd, LD := r, PV := 5);
c3(CU := cu, CD := cd, R := r, LD := FALSE, PV := 3);
q := c1.Q OR c2.Q OR c3.QU;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Timer
VAR_INPUT in1 : BOOL; END_VAR
VAR t1 : TON; t2 : TOF; t3 : TP; q : BOOL; END_VAR
t1(IN := in1, PT := T#100MS);
t2(IN := in1, PT := T#100MS);
t3(IN := in1, PT := T#100MS);
q := t1.Q OR t2.Q OR t3.Q;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Edge
VAR_INPUT x : BOOL; END_VAR
VAR r : R_TRIG; f : F_TRIG; n : INT; END_VAR
r(CLK := x);
f(CLK := x);
IF r.Q OR f.Q THEN n := n + 1; END_IF;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Bistable
VAR_INPUT s : BOOL; r : BOOL; END_VAR
VAR rs1 : RS; sr1 : SR; q : BOOL; END_VAR
rs1(S := s, R1 := r);
sr1(S1 := s, R := r);
q := rs1.Q1 AND sr1.Q1;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_String
VAR s : STRING[40]; t : STRING[40]; n : INT; w : WSTRING[20]; END_VAR
s := 'Hello';
t := CONCAT(s, ' AX');
n := LEN(t) + FIND(t, 'AX');
t := MID(t, 3, 2);
t := REPLACE(t, 'x', 1, 1);
t := INSERT(t, 'abc', 2);
t := DELETE(t, 1, 1);
t := LEFT(t, 2);
t := RIGHT(s, 2);
w := WSTRING#'wide';
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_StrConv
VAR s : STRING[20]; i : INT; r : REAL; END_VAR
s := INT_TO_STRING(42);
i := STRING_TO_INT('17');
r := STRING_TO_REAL('1.5');
END_FUNCTION_BLOCK
TYPE Pt :
STRUCT
  x : INT;
  y : REAL;
  ok : BOOL;
END_STRUCT;
END_TYPE
FUNCTION_BLOCK FB_Struct
VAR a : Pt; b : Pt; e : BOOL; arr : ARRAY[0..3] OF Pt; i : INT; END_VAR
a.x := 3; a.y := 1.5;
b := a;
e := b.x = a.x;
FOR i := 0 TO 3 DO arr[i] := a; arr[i].x := i; END_FOR;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Array
VAR a : ARRAY[0..9] OF DINT; s : DINT; i : INT; m : ARRAY[0..2, 0..2] OF INT; END_VAR
FOR i := 0 TO 9 DO a[i] := i * i; END_FOR;
s := 0;
FOR i := 0 TO 9 BY 2 DO s := s + a[i]; END_FOR;
m[1, 2] := 5;
WHILE s > 100 DO s := s - 7; END_WHILE;
REPEAT s := s + 1; UNTIL s > 10 END_REPEAT;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Case
VAR_INPUT k : INT; END_VAR
VAR r : INT; END_VAR
CASE k OF
  1: r := 10;
  2, 3: r := 20;
  4..9: r := 30;
ELSE r := 0;
END_CASE;
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_SysCall
VAR t : TIME; rt : INT; d : DTL; pa : Program_Alarm; END_VAR
t := TIME_TCK();
rt := RD_SYS_T(OUT => d);
pa(SIG := t > T#1S);
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Conv
VAR b : BYTE; w : WORD; d : DWORD; i : INT; di : DINT; r : REAL; lr : LREAL; ui : UINT; END_VAR
i := BYTE_TO_INT(b); w := INT_TO_WORD(i); di := WORD_TO_DINT(w); r := DINT_TO_REAL(di); lr := REAL_TO_LREAL(r);
ui := INT_TO_UINT(i); d := DINT_TO_DWORD(di); b := WORD_TO_BYTE(w);
END_FUNCTION_BLOCK
FUNCTION F_Ref : INT
VAR_IN_OUT x : INT; END_VAR
x := x + 1; F_Ref := x;
END_FUNCTION
FUNCTION_BLOCK FB_Calls
VAR v : INT; c : FB_Edge; r : INT; END_VAR
r := F_Ref(x := v);
c(x := v > 2);
END_FUNCTION_BLOCK
FUNCTION_BLOCK FB_Variant
VAR v : INT; d : DINT; END_VAR
d := INT_TO_DINT(v);
END_FUNCTION_BLOCK
