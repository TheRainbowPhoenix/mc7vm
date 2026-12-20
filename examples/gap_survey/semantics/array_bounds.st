FUNCTION_BLOCK FB_A1
VAR a : ARRAY[1..5] OF INT; b : ARRAY[-2..2] OF DINT; i : INT; s : DINT; t : DINT; END_VAR
FOR i := 1 TO 5 DO a[i] := i * 3; END_FOR;
FOR i := -2 TO 2 DO b[i] := i * 100; END_FOR;
s := 0; FOR i := 1 TO 5 DO s := s + a[i]; END_FOR;
t := b[-2] + b[2] * 2 + a[5];
END_FUNCTION_BLOCK
