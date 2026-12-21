    'assignop'   => ["<?php \$v=10; \$v+=5; echo \$v; \$v-=3; echo \$v; \$v*=2; echo \$v; \$v%=7; echo \$v;", "1512243", 0],
    'concatassign' => ["<?php \$s=\"a\"; \$s.=\"b\"; \$s.=\"c\"; echo \$s;", "abc", 0],
    'object_property_concat_assign_preserves_shared_alias' => ['<?php class ObjectConcatCowBox { public $text = "a"; } $box = new ObjectConcatCowBox(); $alias = $box->text; $box->text .= "b"; echo $alias . "|" . $box->text;', 'a|ab', 0],
    'object_property_concat_assign_self_append' => ['<?php class ObjectConcatSelfBox { public $text = "xy"; } $box = new ObjectConcatSelfBox(); $box->text .= $box->text; echo $box->text;', 'xyxy', 0],
    'static_property_concat_assign_preserves_shared_alias' => ['<?php class StaticConcatCowBox { public static $text = "a"; } $alias = StaticConcatCowBox::$text; StaticConcatCowBox::$text .= "b"; echo $alias . "|" . StaticConcatCowBox::$text;', 'a|ab', 0],
    'object_property_nested_array_cow_writeback_preserves_alias' => ['<?php class ObjectNestedArrayCowBox { public $items; } $box = new ObjectNestedArrayCowBox(); $box->items = [["a"]]; $alias = $box->items; $box->items[0][] = "b"; echo implode(",", $alias[0]) . "|" . implode(",", $box->items[0]);', 'a|a,b', 0],
    'static_property_nested_array_cow_writeback_preserves_alias' => ['<?php class StaticNestedArrayCowBox { public static $items; } StaticNestedArrayCowBox::$items = [["a"]]; $alias = StaticNestedArrayCowBox::$items; StaticNestedArrayCowBox::$items[0][] = "b"; echo implode(",", $alias[0]) . "|" . implode(",", StaticNestedArrayCowBox::$items[0]);', 'a|a,b', 0],
    'incdec'     => ["<?php \$n=5; echo \$n++; echo \$n; echo ++\$n; echo \$n--; echo \$n;", "56776", 0],
    'issetempty' => ["<?php \$y=null; echo isset(\$y); \$y=3; echo isset(\$y); echo empty(\$y); \$e=0; echo empty(\$e);", "11", 0],

    // ---- batch: statement & type constructs ----