(component
  (core module $a
    (type $t (struct))
    (type $sup (sub (func (param (ref $t)))))
    (type $sub (sub $sup (func (param (ref null $t)))))
    (tag (export "e") (type $sub)))
  (core module $b
    (type $t (struct))
    (type $sup (sub (func (param (ref $t)))))
    (import "a" "e" (tag (type $sup))))
  (core instance $a (instantiate $a))
  (core instance $b (instantiate $b (with "a" (instance $a)))))
