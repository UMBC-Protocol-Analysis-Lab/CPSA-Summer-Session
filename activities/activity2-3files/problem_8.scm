(herald "Problem 8" (bound 10))

(defprotocol prob8 basic
  (defrole init
    (vars (a b c name) (n-a n-b text) (k skey))
    (trace (send (cat a n-a))
	   (recv (enc b k n-a n-b (ltk a c)))
	   (send (enc n-b k))))
  (defrole resp
    (vars (b a c name) (n-a n-b text) (k skey))
    (trace (recv (cat a n-a))
	   ;;TODO: fill in this message
	   (recv (enc a k (ltk b c)))
	   (recv (enc n-b k))))
  (defrole serv
    (vars (c a b name) (n-a n-b text) (k skey))
    (trace (recv (cat b (enc a n-a n-b (ltk b c))))
	   (send (enc b k n-a n-b (ltk a c)))
	   (send (enc a k (ltk b c))))
    (uniq-orig k)))

(defskeleton prob8
  (vars (a b c name) (n-b text))
  (defstrand resp _ (a a) (b b) (c c) (n-b n-b)) ;;TODO: fill in strand depth, integer
  (non-orig (ltk b c) (ltk a c))
  (uniq-orig n-b))

;;; Ensure encryption key remains secret.
(defskeleton prob8
  (vars (a b c name) (n-b text) (k skey))
  (defstrand resp _ (a a) (b b) (c c) (n-b n-b) (k k)) ;;TODO: fill in strand depth, integer
  (deflistener k)
  (non-orig (ltk b c) (ltk a c))
  (uniq-orig n-b))
