# Scala

**English** | [简体中文](../zh-CN/languages/scala.md) | [Standards index](../translations.md)

## Comments and ecosystem libraries

- Use Scaladoc for methods, top-level functions and shared values. Explain effect execution, evaluation order and resource lifetimes where callers depend on them. [Shared documentation rules](documentation.md)
- Check Scala 2 or 3 and the sbt or Mill configuration. Use the actual Cats Effect, ZIO or Akka/Pekko contracts for fibers, actors and resources. Verify on the configured Scala versions. [Scala](https://docs.scala-lang.org/scala3/guides/scaladoc/index.html)
