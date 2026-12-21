    'reference_array_replace_recursive_does_not_write_through_base_alias' =>
        ['<?php $v = ["x" => 1]; $a = ["n" => &$v]; $b = array_replace_recursive($a, ["n" => ["y" => 2]]); $v["x"] = 9; echo $b["n"]["x"] . "|" . $b["n"]["y"] . "|" . $v["x"];', '1|2|9', 0],
    'reference_array_replace_recursive_scalar_does_not_write_through_base_alias' =>
        ['<?php $v = 1; $a = ["n" => &$v]; $b = array_replace_recursive($a, ["n" => 2]); echo $v . "|" . $b["n"] . "|"; $v = 9; echo $b["n"] . "|" . $v;', '1|2|2|9', 0],