(herald "Problem 7")

;; Fill in the missing message components and skeleton assumptions.
;; A and S share kas; B and S share kbs; S generates kab.

(defprotocol yahalom basic
  (defrole initiator
    (vars (a b s name) (na nb text) (kas kbs kab skey))
    (trace
      (send a na)
      ;; TODO 1: Receive the server's two encrypted components:
      ;;         one addressed to A and one ticket addressed to B.
      ;;         The first component must bind B, kab, na, and nb.
      ;;         The second must bind A and kab.
      (send (enc a kab kbs) (enc nb kab))))
  (defrole responder
    (vars (a b s name) (na nb text) (kbs kab skey))
    (trace
      (recv a na)
      (send b (enc a na nb kbs))
      ;; TODO 2: Receive the ticket for B and the proof protected by kab.
      ))
  (defrole server
    (vars (a b s name) (na nb text) (kas kbs kab skey))
    (trace
      (recv b (enc a na nb kbs))
      ;; TODO 3: Send A the encrypted record containing B, kab, na, nb,
      ;;         and also send B its ticket containing A and kab.
      )))

;; A's point of view
(defskeleton yahalom
  (vars (a b s name) (na text) (kas kbs kab skey))
  (defstrand initiator 3 (a a) (b b) (s s) (na na)
             (kas kas) (kbs kbs) (kab kab))
  (uniq-orig na)
  (non-orig kas kbs))

;; B's point of view
(defskeleton yahalom
  (vars (a b s name) (na nb text) (kbs kab skey))
  (defstrand responder 3 (a a) (b b) (s s) (na na) (nb nb) (kbs kbs))
  (uniq-orig nb)
  (non-orig kbs))

;; S's point of view
(defskeleton yahalom
  (vars (a b s name) (na nb text) (kas kbs kab skey))
  (defstrand server 2 (a a) (b b) (s s) (na na) (nb nb)
             (kas kas) (kbs kbs) (kab kab))
  ;; TODO 4: State that kab originates uniquely at S.
  (non-orig kas kbs))
