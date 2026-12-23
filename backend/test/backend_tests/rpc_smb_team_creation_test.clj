;; This Source Code Form is subject to the terms of the Mozilla Public
;; License, v. 2.0. If a copy of the MPL was not distributed with this
;; file, You can obtain one at http://mozilla.org/MPL/2.0/.
;;
;; Copyright (c) KALEIDOS INC

(ns backend-tests.rpc-smb-team-creation-test
  (:require
   [app.config :as cf]
   [app.db :as db]
   [app.rpc :as-alias rpc]
   [backend-tests.helpers :as th]
   [clojure.test :as t]))

(t/use-fixtures :once th/state-init)
(t/use-fixtures :each th/database-reset)

(def ^:private team-name "Rogue team")

(defn- create-team!
  [profile]
  (th/command! {::th/type :create-team
                ::rpc/profile-id (:id profile)
                :name team-name}))

(defn- create-team-with-invitations!
  [profile]
  (th/command! {::th/type :create-team-with-invitations
                ::rpc/profile-id (:id profile)
                :name team-name
                :emails #{}
                :role :editor}))

(defn- teams-named-like-request
  []
  (db/query (:app.db/pool th/*system*) :team {:name team-name}))

(defn- assert-refused
  [out]
  (t/is (not (th/success? out)))
  (let [edata (-> out :error ex-data)]
    (t/is (= :restriction (:type edata)))
    (t/is (= :team-creation-disabled (:code edata))))
  (t/is (empty? (teams-named-like-request))))

(defn- assert-created
  [out]
  (t/is (th/success? out))
  (t/is (= team-name (-> out :result :name)))
  (t/is (= 1 (count (teams-named-like-request)))))

(defmacro ^:private with-smb-mode
  [{:keys [sso? workspace-name]} & body]
  `(with-redefs [cf/flags  (if ~sso?
                             (conj cf/flags :x-auth-request-headers)
                             (disj cf/flags :x-auth-request-headers))
                 cf/config (assoc cf/config :smb-default-workspace-name ~workspace-name)]
     ~@body))

(t/deftest create-team-is-refused-in-smb-shared-team-mode
  (with-smb-mode {:sso? true :workspace-name "Acme"}
    (assert-refused (create-team! (th/create-profile* 1 {:is-active true})))))

(t/deftest create-team-with-invitations-is-refused-in-smb-shared-team-mode
  (with-smb-mode {:sso? true :workspace-name "Acme"}
    (assert-refused (create-team-with-invitations! (th/create-profile* 1 {:is-active true})))))

(t/deftest create-team-works-when-sso-is-off
  (with-smb-mode {:sso? false :workspace-name "Acme"}
    (assert-created (create-team! (th/create-profile* 1 {:is-active true})))))

(t/deftest create-team-works-when-no-shared-team-is-configured
  (with-smb-mode {:sso? true :workspace-name nil}
    (assert-created (create-team! (th/create-profile* 1 {:is-active true})))))

(t/deftest create-team-works-when-shared-team-name-is-blank
  (with-smb-mode {:sso? true :workspace-name "   "}
    (assert-created (create-team! (th/create-profile* 1 {:is-active true})))))

(t/deftest create-team-with-invitations-works-when-sso-is-off
  (with-smb-mode {:sso? false :workspace-name "Acme"}
    (assert-created (create-team-with-invitations! (th/create-profile* 1 {:is-active true})))))

(t/deftest internal-team-creation-still-works-in-smb-shared-team-mode
  (with-smb-mode {:sso? true :workspace-name "Acme"}
    (let [profile (th/create-profile* 1 {:is-active true})
          team    (th/create-team* 1 {:profile-id (:id profile)})]
      (t/is (uuid? (:id team)))
      (t/is (some? (:default-project-id team))))))
