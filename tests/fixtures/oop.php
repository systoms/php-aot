<?php
class Point {
    public $x;
    public $y;

    function __construct($a, $b) {
        $this->x = $a;
        $this->y = $b;
    }

    function sum() {
        return $this->x + $this->y;
    }

    function move($dx, $dy) {
        $this->x = $this->x + $dx;
        $this->y = $this->y + $dy;
        return $this->sum();
    }
}

$p = new Point(3, 4);
echo $p->x;
echo $p->y;
echo $p->sum();
echo $p->move(10, 20);
echo $p->x;
echo $p->y;

class Animal {
    public $name;
    function __construct($n) { $this->name = $n; }
    function speak() { return $this->name; }
}
class Dog extends Animal {
    public $breed;
    function __construct($n, $b) {
        $this->name = $n;
        $this->breed = $b;
    }
    function info() { return $this->name; }
}
$d = new Dog("Rex", "lab");
echo $d->name;
echo $d->breed;
echo $d->info();

// class constants
class Config {
    const MAX = 100;
}
echo Config::MAX;
