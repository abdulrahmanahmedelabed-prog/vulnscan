begin
  -- expect-next: CRY012
  select standard_hash(p_password, 'MD5') into l_hash from dual;
  -- expect-next: CRY013
  l_reset_token := dbms_random.string('X', 30);
end;
/
