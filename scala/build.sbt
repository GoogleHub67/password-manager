ThisBuild / scalaVersion := "3.8.4"
ThisBuild / version := "1.0.0"
ThisBuild / organization := "com.googlehub67"

lazy val root = (project in file("."))
  .settings(
    name := "masterkey-classifier",
    Compile / scalacOptions ++= Seq("-deprecation", "-feature", "-unchecked")
  )
