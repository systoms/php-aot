<?php
echo "hello\n";
try { throw new Exception("x"); } catch (Exception $e) { echo "caught:", $e->getMessage(), "\n"; }
