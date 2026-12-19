(component
  (core module $a
    (type $t (struct))
    (type $sup (sub (func (param (ref $t)))))
    (tag (export "e") (type $sup)))
  (core module $b
    (type $t (struct))
    (type $sup (sub (func (param (ref $t)))))
    (type $sub (sub $sup (func (param (ref null $t)))))
    (import "a" "e" (tag (type $sub))))
  (core instance $a (instantiate $a))
  (core instance $b (instantiate $b (with "a" (instance $a)))))
