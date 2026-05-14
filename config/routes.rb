Rails.application.routes.draw do
  root to: "ioc_extractions#index"

  resources :ioc_extractions, only: [ :index, :create, :show, :destroy ]
  resources :companies
  resources :threat_analyses, only: [ :index, :new, :create, :show, :destroy ]

  get "up" => "rails/health#show", as: :rails_health_check
end
