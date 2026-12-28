begin
  select standard_hash(l_file_key, 'SHA256') into l_hash from dual;
  l_reset_token := rawtohex(dbms_crypto.randombytes(32));
  l_order := dbms_random.value(1, 9);
end;
/
