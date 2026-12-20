TYPE Pt :
STRUCT
x : INT;
y : REAL;
END_STRUCT;
END_TYPE
FUNCTION_BLOCK FB_AS
VAR a : Pt; arr : ARRAY[0..3] OF Pt; i : INT; ok : INT; s : INT; END_VAR
a.x := 3; a.y := 1.5;
FOR i := 0 TO 3 DO arr[i] := a; arr[i].x := i * 10; END_FOR;
s := arr[2].x + arr[3].x;
IF s = 50 AND arr[1].y = 1.5 THEN ok := 1; END_IF;
END_FUNCTION_BLOCK
