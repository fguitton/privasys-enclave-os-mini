(component
  (core module $a
    (type $t (struct))
    (tag (export "e") (param (ref $t))))
  (core module $b
    (type $t (struct))
    (import "a" "e" (tag (param (ref $t)))))
  (core instance $a (instantiate $a))
  (core instance $b (instantiate $b (with "a" (instance $a)))))
