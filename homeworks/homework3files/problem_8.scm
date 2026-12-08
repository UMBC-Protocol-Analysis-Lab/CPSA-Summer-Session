(herald "Problem 8")

;; This protocol distributes a session key using timestamps.
;; Model timestamps as text; this exercise does not model clock arithmetic.

(defprotocol wide_mouthed_frog basic
  (defrole initiator
    (vars (a b s name) (ta text) (kas kab skey))
    (trace
      ;; TODO 1: Send A and the encrypted record containing ta, B, and kab.
      ))
  (defrole server
    (vars (a b s name) (ta ts text) (kas kbs kab skey))
    (trace
      (recv a (enc ta b kab kas))
      ;; TODO 2: Forward a record encrypted for B. It must contain the
      ;;         server timestamp, A, and the session key.
      ))
  (defrole responder
    (vars (a b s name) (ts text) (kbs kab skey))
    (trace
      ;; TODO 3: Receive the server's encrypted record for B.
      )))

;; A creates the session key.
(defskeleton wide_mouthed_frog
  (vars (a b s name) (ta text) (kas kab skey))
  (defstrand initiator 1 (a a) (b b) (s s) (ta ta)
             (kas kas) (kab kab))
  (uniq-orig ta kab)
  (non-orig kas))

;; The server forwards the key.
(defskeleton wide_mouthed_frog
  (vars (a b s name) (ta ts text) (kas kbs kab skey))
  (defstrand server 2 (a a) (b b) (s s) (ta ta) (ts ts)
             (kas kas) (kbs kbs) (kab kab))
  (uniq-orig ts)
  (non-orig kas kbs))

;; B's point of view
(defskeleton wide_mouthed_frog
  (vars (a b s name) (ts text) (kbs kab skey))
  (defstrand responder 1 (a a) (b b) (s s) (ts ts) (kbs kbs))
  (non-orig kbs))
