;; This Source Code Form is subject to the terms of the Mozilla Public
;; License, v. 2.0. If a copy of the MPL was not distributed with this
;; file, You can obtain one at http://mozilla.org/MPL/2.0/.
;;
;; Copyright (c) KALEIDOS INC

(ns app.smb
  "Rules for an SMB install: mPass proxy-header SSO with every member on
  one shared team (PENPOT_SMB_DEFAULT_WORKSPACE_NAME)."
  (:require
   [app.common.exceptions :as ex]
   [app.config :as cf]
   [cuerdas.core :as str]))

(defn shared-team-mode?
  []
  (and (contains? cf/flags :x-auth-request-headers)
       (some? (some-> (cf/get :smb-default-workspace-name) str/trim not-empty))))

(defn check-team-creation-allowed!
  "Refuses team creation requested through the RPC API. Internal callers
  (the shared team bootstrap, the personal default team) do not call this."
  []
  (when (shared-team-mode?)
    (ex/raise :type :restriction
              :code :team-creation-disabled
              :hint "this instance uses one shared team for all members; use the existing shared team")))
